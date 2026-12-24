# -*- coding: utf-8 -*-
"""RMD PANEL — one main panel with nodes, users and resellers.

Runs on shared cPanel hosting via Setup Python App / Passenger.
SQLite storage; keep the DB and secrets outside public_html.
The neutral connect host exposes only the node join/heartbeat API.
Legacy database tables are retained for migration safety but have
no UI, route, bot flow or customer API.
"""

import base64
import calendar
import csv
import io
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from urllib.parse import parse_qs


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEHRAN = timezone(timedelta(hours=3, minutes=30))
CENTRAL_DOMAIN = "panel.example.com"
CENTRAL_URL = "https://" + CENTRAL_DOMAIN
CONNECT_DOMAIN = "connect.example.com"
CONNECT_URL = "https://" + CONNECT_DOMAIN
# Resellers sign in on their own subdomain, never on the admin domain.
# The admin can change it in Settings (setting "reseller_domain");
# this constant is only the default for a fresh install.
RESELLER_DOMAIN = "reseller.example.com"
RESELLER_URL = "https://" + RESELLER_DOMAIN
# The only paths that exist on the neutral connect host.
CUSTOMER_API_PATHS = ("/api/node/join", "/api/node/heartbeat")
LEGACY_REMOVED_API_PATHS = ("/api/activate", "/api/heartbeat",
                            "/api/update-check")
HEARTBEAT_INTERVAL_SECONDS = 30
# Node mode: one-time join codes live 30 minutes; nodes heartbeat every
# 30s and count as online for 2 minutes after the last heartbeat.
NODE_JOIN_CODE_TTL_SECONDS = 30 * 60
NODE_HEARTBEAT_INTERVAL_SECONDS = 30
NODE_ONLINE_WINDOW_SECONDS = 120
# Standard end-user service ports on a gateway. A random port is never
# presented as the standard DNS service: consoles/routers only accept
# DNS on 53, HTTPS/SNI on 443 and HTTP on 80. Gateway management is
# outbound heartbeat polling and needs no inbound port at all.
NODE_SERVICE_PORTS = {"dns": 53, "https_sni": 443, "http": 80}

# Gaming-only product: the single sellable plan profile. The two
# retired profiles below exist only so stored legacy data and stale
# forms migrate to "gaming" instead of ever activating again.
PLANS = ("gaming",)
LEGACY_PLANS = ("social", "combined")
PLAN_FA = {
    "gaming": "گیمینگ",
}
ENFORCEMENTS = ("block_proxy_and_clients", "block_clients", "warn_only")
ENFORCEMENT_FA = {
    "block_proxy_and_clients": "قطع پروکسی و کلاینت‌ها",
    "block_clients": "قطع کلاینت‌ها",
    "warn_only": "فقط هشدار",
}
STATUS_FA = {
    "active": "فعال",
    "pending_activation": "در انتظار فعال‌سازی",
    "disabled": "غیرفعال",
    "paused": "متوقف موقت",
    "revoked": "ابطال‌شده",
    "expired": "منقضی",
}
STATUS_EN = {
    "active": "Active",
    "pending_activation": "Pending activation",
    "disabled": "Disabled",
    "paused": "Paused (temporary)",
    "revoked": "Revoked",
    "expired": "Expired",
}
PLAN_EN = {
    "gaming": "Gaming",
}
# Plan rule definitions synced to nodes. Keys mirror the Go matcher's
# gaming preset catalogue (17 categories); the always-locked
# categories (platforms_extra, ai, dev403, adblock, familysafe) and
# the retired social/streaming categories are deliberately absent so
# they can never be enabled from the panel. Game downloads/updates
# are not a plan category either: they are a per-user advanced
# setting (node_users.download_enabled, default open) synced per
# client as download_enabled + the enable_downloads client policy,
# so one user's choice never changes another user's routing.
PLAN_POLICY_CATALOG = (
    ("enable_riot", "Riot / Valorant", "Riot / Valorant"),
    ("enable_epic", "Epic / Fortnite", "Epic / Fortnite"),
    ("enable_steam", "Steam / CS2 / Dota", "Steam / CS2 / Dota"),
    ("enable_pubg", "PUBG", "PUBG"),
    ("enable_call_of_duty", "Call of Duty", "Call of Duty"),
    ("enable_supercell", "Supercell", "Supercell"),
    ("enable_ea", "EA / FC / Apex", "EA / FC / Apex"),
    ("enable_blizzard", "Blizzard", "Blizzard"),
    ("enable_ubisoft", "Ubisoft", "Ubisoft"),
    ("enable_rockstar", "Rockstar / GTA", "Rockstar / GTA"),
    ("enable_roblox", "Roblox", "Roblox"),
    ("enable_shooters_extra", "Shooters Extra", "شوترهای اضافه"),
    ("enable_anime_gacha", "Anime / Gacha", "انیمه / گاچا"),
    ("enable_sports_racing", "Sports / Racing", "ورزشی / مسابقه‌ای"),
    ("enable_coop_survival", "Co-op / Survival", "Co-op / بقا"),
    ("enable_xbox", "Xbox", "Xbox"),
    ("enable_playstation", "PlayStation", "PlayStation"),
)
PLAN_POLICY_KEYS = tuple(k for k, _, _ in PLAN_POLICY_CATALOG)
# Retired social/streaming policy keys: dropped (locked) wherever a
# stored or submitted plan definition still carries them.
LEGACY_POLICY_KEYS = (
    "enable_discord", "enable_twitch", "enable_kick",
    "enable_spotify", "enable_soundcloud", "enable_google",
    "enable_social",
)
DEFAULT_PLAN_DEFINITIONS = {
    "gaming": list(PLAN_POLICY_KEYS),
}
TRIAL_MAX_CLIENTS = 5
TRIAL_DAYS = (1, 3)
DEFAULT_SESSION_DAYS = 365
DEFAULT_LOCKOUT_MAX_FAILURES = 10
DEFAULT_LOCKOUT_WINDOW_MINUTES = 10
DEFAULT_LOCKOUT_MINUTES = 15
DEFAULT_HEARTBEAT_LOST_MINUTES = 15
REMINDER_DAYS = (7, 3, 1)
ORDER_STATUS_FA = {
    "pending": "در انتظار تأیید",
    "approved": "تأییدشده",
    "rejected": "ردشده",
    "cancelled": "لغوشده",
}
ORDER_STATUS_EN = {
    "pending": "Awaiting approval",
    "approved": "Approved",
    "rejected": "Rejected",
    "cancelled": "Cancelled",
}


def order_status_label(status, lang="fa"):
    table = ORDER_STATUS_EN if lang == "en" else ORDER_STATUS_FA
    return table.get(status, status)


# Ready-made rejection reasons (admin picks one in the bot; the buyer
# sees the label in their language and can send a fresh receipt).
REJECT_REASONS = {
    "receipt_unreadable": ("رسید خوانا نیست",
                           "The receipt is not readable"),
    "amount_mismatch": ("مبلغ واریزی با مبلغ سفارش یکی نیست",
                        "The paid amount does not match the order"),
    "payment_not_found": ("واریزی پیدا نشد",
                          "The payment was not found"),
    "duplicate": ("رسید تکراری است", "Duplicate receipt"),
    "other": ("نیاز به بررسی بیشتر", "Needs further checking"),
}
MAX_RECEIPT_RESUBMITS = 3


def order_code(order_id):
    """Short human order code shown to buyer and admin alike."""
    clean = "".join(c for c in str(order_id or "") if c.isalnum())
    return "RMD-" + (clean[:8].upper() or "--------")


# Card-to-card is the only payment method. The orders.payment_mode
# column is kept for historical rows (safe migration: no column is
# dropped) and is always written as "card_to_card"; there is no
# method/provider selection anywhere in the UI or the buy flow.
PAYMENT_MODES = ("card_to_card",)
PAYMENT_MODE_FA = {"card_to_card": "کارت‌به‌کارت"}
DEFAULT_NEON = "#22d3ee"
NEON_PRESETS = [
    ("#22d3ee", "فیروزه‌ای نئونی"),
    ("#00ff88", "سبز نئونی"),
    ("#a855f7", "بنفش نئونی"),
    ("#ff2e88", "صورتی نئونی"),
    ("#ff8a00", "نارنجی نئونی"),
    ("#2979ff", "آبی نئونی"),
    ("#ff1744", "قرمز نئونی"),
    ("#c6ff00", "لیمویی نئونی"),
]
SESSION_TTL = 12 * 3600
LOGIN_MAX_FAILURES = 10
LOGIN_WINDOW = 15 * 60
API_MAX_FAILURES = 30
API_WINDOW = 10 * 60

# Bilingual API errors: stable code -> (fa, en). The Go panel reads
# `status`/`error`; `code`, `error_fa` and `error_en` carry the same
# information explicitly for newer clients.
API_ERRORS = {
    "bad_request": ("درخواست نامعتبر است.", "Bad request."),
    "not_found": ("پیدا نشد.", "Not found."),
    "disabled": ("غیرفعال است.", "Disabled."),
    "expired": ("منقضی شده است.", "Expired."),
    "invalid_domain": ("دامنهٔ گزارش‌شده معتبر نیست.",
                       "The reported domain is not valid."),
    "invalid_ip": ("IP گزارش‌شده معتبر نیست.",
                   "The reported server IP is not valid."),
    "rate_limited": ("تلاش‌های ناموفق زیاد است؛ کمی بعد دوباره تلاش کنید.",
                     "Too many failed attempts; try again later."),
    "unavailable": ("در حال حاضر در دسترس نیست.",
                    "Currently unavailable."),
    "server_not_configured": ("سرور هنوز پیکربندی نشده است.",
                              "The server is not configured yet."),
    "method_not_allowed": ("فقط POST.", "POST only."),
    "invalid_join_code": ("کد اتصال سرور نود معتبر نیست.",
                          "The gateway join code is not valid."),
    "join_code_expired": (
        "کد اتصال سرور نود منقضی شده است؛ از پنل کد جدید بگیرید.",
        "The gateway join code has expired; issue a new one from the panel."),
    "join_code_used": (
        "این کد اتصال قبلاً استفاده شده است؛ هر کد فقط یک بار کار می‌کند.",
        "This join code was already used; each code works only once."),
    "gateway_disabled": ("این سرور نود در پنل غیرفعال است.",
                         "This gateway is disabled in the panel."),
    "invalid_gateway_credential": (
        "کلید اتصالٔ سرور نود معتبر نیست؛ با کد اتصال جدید دوباره وصل شوید.",
        "The gateway credential is not valid; join again with a new join code."),
    "gateway_mismatch": ("شناسهٔ سرور نود با کلید اتصال مطابقت ندارد.",
                         "Gateway id does not match the credential."),
    "gateway_pending_approval": (
        "سرور نود در انتظار تأیید مدیر است.",
        "Gateway is awaiting admin approval."),
    "gateway_rejected": ("سرور نود رد شده است.", "Gateway was rejected."),
}


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def b64url_nopad(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64_decode_loose(text):
    """Decode base64/base64url with or without padding."""
    text = text.strip()
    text += "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text.encode("ascii"))


def hash_password(password, iterations=260000):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                              iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations, base64.b64encode(salt).decode(),
        base64.b64encode(dk).decode())


def check_password(password, stored):
    try:
        algo, iterations, salt_b64, hash_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                                  int(iterations))
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False






def normalize_domain(value):
    value = (value or "").strip().lower()
    if not value:
        return ""
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value)
    value = value.split("/")[0].split("?")[0]
    if value.startswith("*."):
        value = value[2:]
    if ":" in value:  # strip port (not IPv6 — domains only here)
        value = value.split(":")[0]
    return value.rstrip(".")


def valid_domain(value):
    if not value or len(value) > 253:
        return False
    return re.match(
        r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z]{2,63}$", value) is not None


def valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except Exception:
        return False


def normalize_ip(value):
    """Canonical IP text (compressed IPv6) or the stripped input."""
    value = (value or "").strip()
    try:
        return ipaddress.ip_address(value).compressed
    except Exception:
        return value


def valid_neon_color(value):
    return isinstance(value, str) and re.match(
        r"^#[0-9a-fA-F]{6}$", value.strip()) is not None


def normalize_neon_color(value):
    value = (value or "").strip().lower()
    return value if valid_neon_color(value) else None


def fmt_ts(ts):
    if not ts:
        return "—"
    return datetime.fromtimestamp(int(ts), TEHRAN).strftime(
        "%Y-%m-%d %H:%M") + " (تهران)"


def parse_expiry_input(text):
    """Parse 'YYYY-MM-DD' or 'YYYY-MM-DDTHH:MM' as Tehran time -> unix."""
    text = (text or "").strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(text, fmt)
            if fmt == "%Y-%m-%d":
                dt = dt.replace(hour=23, minute=59, second=59)
            return int(dt.replace(tzinfo=TEHRAN).timestamp())
        except ValueError:
            continue
    raise ValueError("bad date")


def add_calendar_months(ts, months):
    """Add calendar months to a unix timestamp (Tehran wall clock).

    The day is clamped to the target month's length, so Jan 31 + 1 month
    lands on Feb 28/29 instead of spilling into March.
    """
    months = int(months)
    if months == 0:
        return int(ts)
    dt = datetime.fromtimestamp(int(ts), TEHRAN)
    total = (dt.year * 12 + (dt.month - 1)) + months
    year, month = divmod(total, 12)
    month += 1
    day = min(dt.day, calendar.monthrange(year, month)[1])
    return int(dt.replace(year=year, month=month, day=day).timestamp())


def add_duration(ts, months, days):
    """Calendar months first, then plain days."""
    return add_calendar_months(ts, months) + int(days) * 86400


def duration_text(months, days, lang="fa"):
    parts = []
    if int(months or 0):
        parts.append("%d %s" % (int(months),
                                ("month" if int(months) == 1 else "months")
                                if lang == "en" else "ماه"))
    if int(days or 0):
        parts.append("%d %s" % (int(days),
                                ("day" if int(days) == 1 else "days")
                                if lang == "en" else "روز"))
    return " + ".join(parts) if parts else "—"


def esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def normalize_plan(value):
    """Canonical plan for a stored/submitted value, or None.

    Gaming-only: the retired "social"/"combined" profiles normalise
    to "gaming" (legacy rows and stale forms keep working as gaming,
    never as social); anything else unknown returns None so fresh
    input can still be rejected.
    """
    plan = str(value or "").strip()
    if plan in PLANS or plan in LEGACY_PLANS:
        return "gaming"
    return None


def plan_label(plan, lang="fa"):
    labels = PLAN_EN if lang == "en" else PLAN_FA
    canonical = normalize_plan(plan)
    if canonical is not None:
        return labels[canonical]
    return plan or "—"


def normalize_allowed_plans(value, fallback=None, allow_empty=False):
    """Normalise allowed_plans to an ordered subset of PLANS.

    Accepts a list/tuple, a JSON string, or a comma-separated string.
    Legacy "social"/"combined" entries migrate to "gaming". Falls
    back to the normalised fallback (or ["gaming"]) when nothing
    valid remains, unless allow_empty keeps an explicit empty list
    (a reseller the admin deliberately allowed no plan).
    """
    items = []
    if isinstance(value, (list, tuple)):
        items = [str(v).strip() for v in value]
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.startswith("["):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, list):
                    items = [str(v).strip() for v in parsed]
            except Exception:
                items = []
        if not items:
            items = [p.strip() for p in re.split(r"[,|/ ]+", text) if p.strip()]
    allowed = ["gaming"] if any(
        normalize_plan(item) == "gaming" for item in items) else []
    if not allowed and not allow_empty:
        allowed = [normalize_plan(fallback) or "gaming"]
    return allowed


def compat_plan(allowed):
    """Legacy single-plan value for an allowed_plans list."""
    return normalize_allowed_plans(allowed)[0]


def allowed_plans_of(row):
    """allowed_plans of a panel row (dict or sqlite3.Row)."""
    raw = None
    plan = None
    try:
        raw = row["allowed_plans"]
    except Exception:
        raw = None
    try:
        plan = row["plan"]
    except Exception:
        plan = None
    return normalize_allowed_plans(raw, fallback=plan)


def normalize_plan_definitions(raw):
    """Canonical plan rule definitions; ValueError on bad input.

    Gaming-only: retired "social"/"combined" definitions and the
    retired social/streaming categories are dropped (locked), never
    synced. When only a legacy "combined" definition exists its
    gaming categories carry over, so the admin's gaming toggles
    survive the migration. Unknown plans/categories and
    always-locked categories are rejected, mirroring the node
    matcher, so the panel can never sync a definition the node
    would refuse.
    """
    if raw is None:
        return {p: list(v) for p, v in DEFAULT_PLAN_DEFINITIONS.items()}
    if isinstance(raw, str):
        raw = json.loads(raw) if raw.strip() else {}
    if not isinstance(raw, dict):
        raise ValueError("plan definitions must be an object")
    gaming_keys = None
    combined_keys = None
    for plan, keys in raw.items():
        if plan not in PLANS and plan not in LEGACY_PLANS:
            raise ValueError("unknown plan %r" % (plan,))
        if not isinstance(keys, (list, tuple)):
            raise ValueError("plan %s rules must be a list" % plan)
        seen = set()
        for key in keys:
            key = str(key).strip()
            if key in LEGACY_POLICY_KEYS:
                continue  # retired social/streaming: locked off
            if key not in PLAN_POLICY_KEYS:
                raise ValueError(
                    "plan %s: unknown or locked policy %r" % (plan, key))
            seen.add(key)
        cleaned = [k for k in PLAN_POLICY_KEYS if k in seen]
        if plan == "gaming":
            gaming_keys = cleaned
        elif plan == "combined":
            combined_keys = cleaned
        # A legacy "social" definition carries no gaming categories;
        # it is dropped and gaming keeps its own/default rules.
    if gaming_keys is None:
        gaming_keys = combined_keys if combined_keys is not None \
            else list(DEFAULT_PLAN_DEFINITIONS["gaming"])
    return {"gaming": gaming_keys}


def get_plan_definitions(conn):
    """Stored plan rules, falling back to defaults on any bad value."""
    try:
        return normalize_plan_definitions(
            get_setting(conn, "plan_rules_json", "") or None)
    except Exception:
        return {p: list(v) for p, v in DEFAULT_PLAN_DEFINITIONS.items()}


def user_download_enabled(user):
    """Per-user download routing flag; default open.

    Missing/NULL/empty (legacy rows, sample dicts, old backups)
    means open. Only an explicit 0/false/off/no means closed, so a
    partial record can never silently close a user's downloads.
    """
    try:
        raw = user["download_enabled"]
    except Exception:
        return True
    if raw is None or raw == "":
        return True
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() not in (
        "0", "false", "off", "no")


# Per-user gaming category selection (server-panel custom_policies).
# Stored in node_users.custom_policies as '' (inherit every globally
# enabled category) or a JSON list of enable_* keys (explicit
# selection; '[]' means no category). Sync intersects the selection
# with the global plan rules, so a globally-off category can never be
# sold per user, exactly like the server panel.
NO_POLICY_SENTINEL = "enable_none"


def parse_custom_policies(raw):
    """Explicit selection list, or None when inheriting globals."""
    if raw is None:
        return None
    if isinstance(raw, (list, tuple)):
        values = [str(v).strip() for v in raw]
    else:
        text = str(raw).strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = [v.strip() for v in text.split(",")]
        if not isinstance(parsed, list):
            return None
        values = [str(v).strip() for v in parsed]
    return [k for k in PLAN_POLICY_KEYS if k in set(values)]


def normalize_custom_policies_input(value):
    """Validate an API/form selection; return the stored string.

    None means inherit (stored ''); a list is an explicit selection
    (possibly empty). Unknown/locked keys are rejected so a typo can
    never silently strip or widen a user's categories.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        value = [v.strip() for v in value.split(",") if v.strip()]
    if not isinstance(value, (list, tuple)):
        raise ValueError("custom_policies must be a list")
    seen = set()
    for item in value:
        key = str(item).strip()
        if key not in PLAN_POLICY_KEYS:
            raise ValueError("unknown or locked policy %r" % (key,))
        seen.add(key)
    return json.dumps([k for k in PLAN_POLICY_KEYS if k in seen])


def user_custom_policies(user):
    """Explicit per-user selection list, or None when inheriting."""
    try:
        raw = user["custom_policies"]
    except Exception:
        return None
    return parse_custom_policies(raw)


def effective_custom_policies(user, global_keys):
    """Categories actually synced for one user (global ∩ selection).

    An empty result is sent as the enable_none sentinel: on the node
    an empty custom_policies list means "inherit globals", so the
    sentinel (an unknown key, which matches nothing) is the only way
    to say "no category" without widening access back up.
    """
    selection = user_custom_policies(user)
    if selection is None:
        effective = [k for k in PLAN_POLICY_KEYS if k in set(global_keys)]
    else:
        effective = [k for k in selection if k in set(global_keys)]
    return effective or [NO_POLICY_SENTINEL]


def plan_labels(allowed, lang="fa"):
    plans = normalize_allowed_plans(allowed, allow_empty=True)
    if not plans:
        return "No allowed plan" if lang == "en" else "بدون پلن مجاز"
    return " + ".join(plan_label(p, lang) for p in plans)




class TrialAlreadyUsedError(ValueError):
    """A trial identity (person/domain/IP/id) was already consumed."""


def normalize_trial_identity(kind, value):
    value = ("" if value is None else str(value)).strip()
    if not value:
        return ""
    if kind == "telegram_id":
        return value.lstrip("@").lower()
    if kind == "phone":
        digits = re.sub(r"\D", "", value)
        if digits.startswith("0098"):
            digits = digits[4:]
        elif digits.startswith("98") and len(digits) == 12:
            digits = digits[2:]
        return digits.lstrip("0")
    if kind == "domain":
        return normalize_domain(value)
    if kind in ("server_ip", "ip"):
        return normalize_ip(value).lower()
    return value.lower()


def trial_identity_hash(kind, value):
    normalized = normalize_trial_identity(kind, value)
    if not normalized:
        return ""
    return hashlib.sha256(
        ("trial:%s:%s" % (kind, normalized)).encode("utf-8")).hexdigest()


def trial_identities_from(telegram_id="", phone="", domain="",
                          server_ip=""):
    """(kind, hash) pairs for every non-empty trial identity."""
    pairs = []
    for kind, value in (("telegram_id", telegram_id), ("phone", phone),
                        ("domain", domain), ("server_ip", server_ip)):
        digest = trial_identity_hash(kind, value)
        if digest:
            pairs.append((kind, digest))
    return pairs


def register_trial_identities(conn, identities, subject_id, created_at,
                              ignore_existing=False):
    """Record trial identity hashes (one free trial per identity).

    Idempotent: existing hashes are kept unless ignore_existing is
    False, in which case the newest registration wins.
    """
    verb = "INSERT OR IGNORE" if ignore_existing else \
        "INSERT OR REPLACE"
    count = 0
    for kind, digest in identities or []:
        if not digest:
            continue
        conn.execute(
            verb + " INTO trial_identities"
            "(identity_hash,kind,subject_id,created_at) "
            "VALUES(?,?,?,?)",
            (digest, kind, str(subject_id), int(created_at or 0)))
        count += 1
    return count






# --- master UI language (EN default, FA option, persistent choice) ---

LANGS = ("en", "fa")

I18N = {
    "master_panel": ("Master panel", "پنل مستر"),
    "dashboard": ("Dashboard", "داشبورد"),
    "orders": ("Orders", "سفارش‌ها"),
    "nodes": ("Nodes", "نودها"),
    "users": ("Users", "کاربران"),
    "resellers": ("Resellers", "نماینده‌ها"),
    "sales_bot": ("Sales bot", "ربات فروش"),
    "sales": ("Bot web panel", "پنل تحت وب ربات"),
    "settings_system": ("Settings & system", "تنظیمات و سیستم"),
    "settings": ("Settings", "تنظیمات"),
    "general": ("General", "عمومی"),
    "backup": ("Backup", "بکاپ"),
    "appearance": ("Appearance", "ظاهر"),
    "advanced": ("Advanced settings", "تنظیمات پیشرفته"),
    "more": ("More", "بیشتر"),
    "actions": ("Actions", "عملیات"),
    "view": ("View", "مشاهده"),
    "logout": ("Log out", "خروج"),
    "login": ("Log in", "ورود"),
    "login_title": ("Master panel login", "ورود به پنل مستر"),
    "username": ("Username", "نام کاربری"),
    "password": ("Password", "رمز عبور"),
    "totp_code": ("Two-factor code (if enabled)", "کد ورود دومرحله‌ای (اگر فعال است)"),
    "trial": ("Trial", "تست"),
    "allowed_plans": ("Allowed plans", "پلن‌های مجاز"),
    "pause": ("Pause temporarily", "توقف موقت"),
    "resume": ("Resume", "ادامه (رفع توقف)"),
    "search": ("Search", "جست‌وجو"),
    "customer": ("Customer", "مشتری"),
    "status": ("Status", "وضعیت"),
    "plan": ("Plan", "پلن"),
    "expires": ("Expiry", "انقضا"),
    "not_found": ("Not found", "پیدا نشد"),
    "back": ("Back", "بازگشت"),
}


def t(lang, key):
    pair = I18N.get(key)
    if not pair:
        return key
    return pair[0] if lang == "en" else pair[1]


# Legacy templates are Persian; when the master language is English the
# rendered page passes through this phrase map so the whole main UI
# (forms, tables, messages) reads in English. Dynamic values (customer
# names, keys, domains) are not phrases and stay untouched.
FA_TO_EN = [
    ("غیرفعال‌کردن یا ابطال در اتصال خودکار بعدی پنل مشتری اعمال می‌شود؛ اتصال خودکار هر",
     "Disabling or revoking applies on the customer panel's next heartbeat; heartbeats run every"),
    ("ثانیه است، پس وقتی پنل مشتری آنلاین باشد حداکثر حدود",
     "seconds, so while the customer panel is online it takes at most about"),
    ("ثانیه طول می‌کشد.", "seconds."),
    ("دامنه/IP را اینجا هم می‌توانید عوض کنید؛ برای انتقال به سرور جدید معمولاً «ریست نصب» + «پاک‌کردن قفل دامنه/IP» لازم است تا در فعال‌سازی بعدی دوباره قفل شود.",
     "You can also change the domain/IP here; moving to a new server usually needs Reset installation + Clear domain/IP binding so it locks again on the next activation."),
    ("تمدید از انقضای فعلی یا همین حالا (هرکدام دیرتر است) حساب می‌شود.",
     "The extension counts from the current expiry or now, whichever is later."),
    ("توکن فقط به‌صورت رمزنگاری‌شده در دیتابیس ذخیره می‌شود (کلید رمزنگاری بیرون از دیتابیس است) و در پنل مستر هرگز نمایش داده نمی‌شود؛ فقط ماسک‌شده دیده می‌شود. پرداخت فقط کارت‌به‌کارت است و رسید در ربات بررسی می‌شود.",
     "The token is stored only encrypted in the database (the encryption key lives outside the database) and is never shown in the master panel, only masked. Payment is card-to-card only; receipts are checked in the bot."),
    ("رنگ نئون در تنظیمات پنل مستر ذخیره می‌شود و بلافاصله روی همین پنل اعمال می‌شود.",
     "The neon colour is stored in the master settings and applies to this panel immediately."),
    ("کلید خصوصی هرگز در این صفحه یا دیتابیس نمایش داده نمی‌شود. راهنمای کامل نصب و بکاپ در README.fa.md است.",
     "The private key is never shown on this page or stored in the database. Full install/backup guide: README.fa.md."),
    ("هنوز رمز ورودی ثبت نشده است. توکن راه‌اندازی (RMD_SETUP_TOKEN) و یک رمز قوی وارد کنید.",
     "No login password is set yet. Enter the setup token (RMD_SETUP_TOKEN), a username and a strong password."),
    ("متغیر RMD_SETUP_TOKEN تنظیم نشده است؛ آن را در تنظیمات برنامه روی هاست بگذارید و صفحه را تازه کنید.",
     "RMD_SETUP_TOKEN is not set; set it in the app settings on the host and refresh."),
    ("کلید خصوصی امضا تنظیم نشده است؛ فعال‌سازی مشتری کار نمی‌کند. به صفحه «تنظیمات و سیستم» بروید.",
     "The signing private key is not configured; customer activation will not work. Go to Settings & system."),
    ("سفارش در انتظار تأیید است؛ در صفحه «سفارش‌ها» بررسی کنید.",
     "order(s) await approval; review them on the Orders page."),
    ("تست ۱ روزه یا ۳ روزه؛ مدت از اولین فعال‌سازی شروع می‌شود.",
     "1-day or 3-day trial; the duration starts at the first activation."),
    ("فقط مدیر دسترسی دارد.", "Only the admin has access."),
    ("RMD PANEL — پنل مستر", "RMD PANEL — Master panel"),
    ("پنل مستر", "Master panel"),
    ("سفارش‌های ربات فروش", "Sales-bot orders"),
    ("سفارش‌ها", "Orders"),
    ("سفارش", "Order"),
    ("تنظیمات و سیستم", "Settings & system"),
    ("تنظیمات ظاهری پنل مستر", "Master panel appearance"),
    ("سیستم و کلید عمومی", "System & public key"),
    ("راه‌اندازی اولیه پنل مستر", "Master panel initial setup"),
    ("ورود به پنل مستر", "Master panel login"),
    ("نام مشتری *", "Customer name *"),
    ("نام مشتری", "Customer name"),
    ("آیدی تلگرام مشتری", "Customer Telegram ID"),
    ("شماره تماس", "Phone"),
    ("مبلغ پرداختی (تومان)", "Amount paid (Toman)"),
    ("مبلغ پرداختی", "Amount paid"),
    ("پلن تست", "Trial plan"),
    ("پلن *", "Plan *"),
    ("پلن‌های قابل فروش", "Sellable plans"),
    ("پلن", "Plan"),
    ("مدت — ماه تقویمی", "Duration — calendar months"),
    ("مدت — روز", "Duration — days"),
    ("حداکثر کلاینت (۰ = نامحدود)", "Max clients (0 = unlimited)"),
    ("حداکثر کلاینت", "Max clients"),
    ("سقف کلاینت (۰=نامحدود)", "Client cap (0=unlimited)"),
    ("سقف کلاینت", "Client cap"),
    ("دامنه (خالی = قفل در اولین فعال‌سازی)", "Domain (empty = lock on first activation)"),
    ("IP سرور مشتری (خالی = قفل در اولین فعال‌سازی)", "Customer server IP (empty = lock on first activation)"),
    ("مهلت ارفاقی پس از قطع ارتباط (ساعت)", "Offline grace period (hours)"),
    ("مهلت ارفاقی / رفتار", "Grace / enforcement"),
    ("رفتار هنگام ابطال/انقضا", "Behaviour on revoke/expiry"),
    ("تاریخ انقضا (به وقت تهران)", "Expiry date (Tehran time)"),
    ("قابلیت‌ها (features) — با ویرگول جدا کنید", "Features — comma-separated"),
    ("قابلیت‌ها", "Features"),
    ("یادداشت داخلی", "Internal notes"),
    ("یادداشت", "Notes"),
    ("ساخت تست ۱ روزه", "Create 1-day trial"),
    ("ساخت تست ۳ روزه", "Create 3-day trial"),
    ("جست‌وجو: مشتری، دامنه، IP، تلگرام، تلفن…", "Search: customer, domain, IP, Telegram, phone…"),
    ("همه وضعیت‌ها", "All statuses"),
    ("همه پلن‌ها", "All plans"),
    ("همه سفارش‌ها", "All orders"),
    ("جست‌وجو", "Search"),
    ("تلگرام / تلفن", "Telegram / phone"),
    ("تلگرام / تلفن مشتری", "Customer Telegram / phone"),
    ("وضعیت", "Status"),
    ("دامنه / IP قفل‌شده", "Locked domain / IP"),
    ("انقضا / مدت", "Expiry / duration"),
    ("آخرین اتصال خودکار", "Last heartbeat"),
    ("کلید فعال‌سازی", "Activation key"),
    ("(فقط هش ذخیره شده)", "(only the hash is stored)"),
    ("صدور / انقضا", "Issued / expiry"),
    ("اولین فعال‌سازی", "First activation"),
    ("آخرین فعال‌سازی", "Last activation"),
    ("نسخه پنل مشتری / تعداد کلاینت", "Customer panel version / client count"),
    ("وضعیت گزارش‌شده در اتصال خودکار", "Status reported in heartbeat"),
    ("IP/دامنه گزارش‌شده", "Reported IP/domain"),
    ("منبع ساخت", "Created via"),
    ("ربات فروش", "Sales bot"),
    ("تمدید", "Extend"),
    ("افزودن ماه تقویمی", "Add calendar months"),
    ("افزودن روز", "Add days"),
    ("ویرایش", "Edit"),
    ("ذخیره ویرایش", "Save changes"),
    ("رویدادها", "Events"),
    ("زمان", "Time"),
    ("رویداد", "Event"),
    ("جزئیات", "Details"),
    ("غیرفعال‌کردن", "Disable"),
    ("ابطال", "Revoke"),
    ("فعال‌کردن دوباره", "Reactivate"),
    ("ریست نصب / انتقال", "Reset installation / transfer"),
    ("پاک‌کردن قفل دامنه/IP", "Clear domain/IP binding"),
    ("ساخت کلید فعال‌سازی جدید", "Generate a new activation key"),
    ("کلید فعال‌سازی جدید", "New activation key"),
    ("نصب فعلی پاک شود تا روی نصب جدید فعال شود؟ انقضا و قفل دامنه/IP می‌مانند.",
     "Clear the current installation so it can activate elsewhere? Expiry and domain/IP binding stay."),
    ("قفل دامنه/IP پاک شود تا در فعال‌سازی بعدی دوباره قفل شود؟",
     "Clear the domain/IP binding so it locks again on the next activation?"),
    ("کلید قبلی باطل و کلید جدید ساخته شود؟",
     "Invalidate the old key and generate a new one?"),
    ("ارسال مجدد کلید به خریدار", "Resend key to buyer"),
    ("ارسال مجدد کلید", "Resend key"),
    ("ارسال شده:", "Sent:"),
    ("ارسال نشده", "Not sent"),
    ("رسید:", "Receipt:"),
    ("قیمت (تومان)", "Price (Toman)"),
    ("قیمت", "Price"),
    ("فیروزه‌ای نئونی", "Turquoise neon"),
    ("سبز نئونی", "Green neon"),
    ("بنفش نئونی", "Purple neon"),
    ("صورتی نئونی", "Pink neon"),
    ("نارنجی نئونی", "Orange neon"),
    ("آبی نئونی", "Blue neon"),
    ("قرمز نئونی", "Red neon"),
    ("لیمویی نئونی", "Lime neon"),
    ("ماه", "Months"),
    ("روز", "Days"),
    ("ثبت", "Created"),
    ("عملیات", "Actions"),
    ("فیلتر", "Filter"),
    ("سفارشی نیست.", "No orders."),
    ("وضعیت اتصال", "Connection status"),
    ("آخرین خطا", "Last error"),
    ("آخرین بررسی اتصال", "Last connection check"),
    ("آخرین فعالیت ربات", "Last bot activity"),
    ("توکن ربات", "Bot token"),
    ("تست اتصال به تلگرام", "Test Telegram connection"),
    ("تست اتصال ربات", "Bot connection test"),
    ("تنظیمات ربات", "Bot settings"),
    ("ربات فروش فعال باشد", "Sales bot enabled"),
    ("توکن ربات (خالی = بدون تغییر؛ مقدار فعلی:", "Bot token (empty = unchanged; current:"),
    ("توکن جدید را اینجا بگذارید", "Put the new token here"),
    ("آیدی عددی تلگرام مدیر (تأییدکننده سفارش‌ها)", "Admin's numeric Telegram ID (order approver)"),
        ("توکن ذخیره‌شده پاک شود", "Clear the stored token"),
    ("متن خوشامد / توضیح ربات", "Welcome / bot description text"),
    ("ذخیره تنظیمات ربات", "Save bot settings"),
    ("اجرای ربات روی cPanel", "Running the bot on cPanel"),
    ("رنگ نئون", "Neon colour"),
    ("انتخاب رنگ", "Pick a colour"),
    ("کد رنگ", "Colour code"),
    ("رنگ‌های آماده", "Preset colours"),
    ("ذخیره و اعمال رنگ نئون", "Save & apply neon colour"),
    ("نام پنل", "Panel name"),
    ("دامنه مرکزی", "Central domain"),
    ("مسیر دیتابیس", "Database path"),
    ("سفارش‌های در انتظار تأیید", "Orders awaiting approval"),
    ("فاصله اتصال خودکار", "Heartbeat interval"),
    ("زمان سرور", "Server time"),
    ("ثانیه", "seconds"),
    ("کلید عمومی (base64) — همین را در پنل مشتری بگذارید:", "Public key (base64) — put this in the customer panel:"),
    ("کلید عمومی (hex):", "Public key (hex):"),
    ("اثر انگشت (SHA-256، ۱۶ نویسه اول):", "Fingerprint (SHA-256, first 16 chars):"),
    ("منبع کلید خصوصی:", "Private key source:"),
    ("توکن راه‌اندازی", "Setup token"),
    ("رمز پنل مستر (حداقل ۱۰ نویسه)", "Master password (at least 10 characters)"),
    ("تکرار رمز", "Repeat password"),
    ("ثبت رمز", "Set password"),
    ("رمز عبور", "Password"),
    ("ورود", "Log in"),
    ("خروج", "Log out"),
    ("بازگشت به تنظیمات ربات", "Back to bot settings"),
    ("بازگشت به سفارش‌ها", "Back to orders"),
    ("بازگشت به تنظیمات", "Back to settings"),
    ("بازگشت", "Back"),
    ("کپی کلید", "Copy key"),
    ("پیدا نشد", "Not found"),
    ("صفحه پیدا نشد.", "Page not found."),
    ("عملیات نامعتبر.", "Invalid action."),
    ("خطا", "Error"),
    ("درخواست نامعتبر است (CSRF). صفحه را تازه کنید.", "Invalid request (CSRF). Refresh the page."),
    ("درخواست نامعتبر است (CSRF).", "Invalid request (CSRF)."),
    ("هنوز رمز پنل مستر تنظیم نشده است.", "The master password is not set yet."),
    ("تلاش‌های ناموفق زیاد است؛ کمی بعد دوباره تلاش کنید.", "Too many failed attempts; try again later."),
    ("تلاش‌های ناموفق زیاد است.", "Too many failed attempts."),
    ("رمز عبور اشتباه است.", "Wrong username or password."),
    ("توکن راه‌اندازی اشتباه است.", "Wrong setup token."),
    ("رمز باید حداقل ۱۰ نویسه باشد.", "Password must be at least 10 characters."),
    ("تکرار رمز یکسان نیست.", "Passwords do not match."),
    ("نام مشتری لازم است.", "Customer name is required."),
    ("دامنه معتبر نیست.", "The domain is not valid."),
    ("IP سرور معتبر نیست.", "The server IP is not valid."),
    ("سقف کلاینت، مدت، مبلغ و مهلت ارفاقی باید عدد باشند.", "Client cap, duration, amount and grace must be numbers."),
    ("مقادیر عددی نمی‌توانند منفی باشند.", "Numeric values cannot be negative."),
    ("مدت را با ماه و/یا روز مشخص کنید (هر دو نمی‌توانند صفر باشند).", "Set a duration in months and/or days (both cannot be zero)."),
    ("رفتار هنگام ابطال معتبر نیست.", "Invalid enforcement behaviour."),
    ("آیدی تلگرام یا شماره تماس بیش از حد بلند است.", "Telegram ID or phone is too long."),
    ("تاریخ انقضا معتبر نیست.", "The expiry date is not valid."),
    ("ماه و/یا روز تمدید را مشخص کنید.", "Set extension months and/or days."),
    ("تست فقط ۱ یا ۳ روزه است و پلن و سقف کلاینت باید معتبر باشند.", "Trials are 1 or 3 days only, with a valid plan."),
    ("آیدی تلگرام مدیر باید عددی باشد.", "Admin's Telegram ID must be numeric."),
    ("متن خوشامد بیش از حد بلند است.", "The welcome text is too long."),
    ("پلن‌های قابل فروش معتبر نیستند: قیمت/مدت/سقف باید عدد نامنفی و مدت هر پلن مثبت باشد.", "Sellable plans are invalid: price/duration/cap must be non-negative numbers and each duration positive."),
    ("قالب توکن ربات معتبر نیست.", "The bot token format is not valid."),
    ("رنگ نئون معتبر نیست؛ قالب درست", "Invalid neon colour; the correct format is"),
    ("است، مثل", "e.g."),
    ("ارسال رسید توسط خریدار + تأیید دستی مدیر", "Buyer sends a receipt + manual approval by the admin"),
    ("تأیید دستی", "Manual approval"),
    ("قطع پروکسی و کلاینت‌ها", "Block proxy and clients"),
    ("قطع کلاینت‌ها", "Block clients"),
    ("فقط هشدار", "Warn only"),
    ("گیمینگ", "Gaming"),
    ("در انتظار فعال‌سازی", "Pending activation"),
    ("در انتظار تأیید", "Awaiting approval"),
    ("تأییدشده", "Approved"),
    ("ردشده", "Rejected"),
    ("لغوشده", "Cancelled"),
    ("ابطال‌شده", "Revoked"),
    ("غیرفعال", "Disabled"),
    ("منقضی", "Expired"),
    ("فعال", "Active"),
    ("نامحدود", "Unlimited"),
    ("تومان", "Toman"),
    ("کلاینت", "clients"),
    ("نسخه", "version"),
    ("— (قفل نشده)", "— (not locked)"),
    ("— (هنوز قفل نشده)", "— (not locked yet)"),
    ("پس از اولین فعال‌سازی", "after first activation"),
    ("ساعت", "hours"),
    ("رد", "Reject"),
    ("نامشخص", "Unknown"),
    ("تنظیم شده", "set"),
    ("تنظیم نشده", "not set"),
    ("مشتری تست", "Trial customer"),
    ("(تهران)", "(Tehran)"),
    ("سفارش رد شود؟", "Reject this order?"),
    ("مدت", "Duration"),
]
FA_TO_EN.sort(key=lambda pair: -len(pair[0]))


def translate_ui(html_text, lang):
    if lang != "en":
        return html_text
    for fa, en in FA_TO_EN:
        if fa in html_text:
            html_text = html_text.replace(fa, en)
    return html_text




def totp_code(secret_b32, at_time, digits=6, period=30):
    import struct
    key = base64.b32decode(secret_b32.strip().upper() + "=" * (
        -len(secret_b32.strip()) % 8))
    counter = int(at_time) // period
    digest = hmac.new(key, struct.pack(">Q", counter),
                      hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def verify_totp(secret_b32, code, at_time):
    """Return the matched counter, or None. Window: ±1 period."""
    code = (code or "").strip()
    if not secret_b32 or not code.isdigit():
        return None
    for drift in (-1, 0, 1):
        when = int(at_time) + drift * 30
        try:
            if hmac.compare_digest(totp_code(secret_b32, when), code):
                return when // 30
        except Exception:
            return None
    return None


# --------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------

def default_db_path():
    home = os.path.expanduser("~")
    if home and os.path.isdir(home):
        return os.path.join(home, "panel-data", "panel.db")
    return os.path.join(BASE_DIR, "data", "panel.db")


def _env(name, default=""):
    """RMD_* environment variable."""
    return os.environ.get("RMD_" + name, default)


def load_config(overrides=None):
    cfg = {
        "db_path": _env("DB_PATH") or default_db_path(),
        "admin_password_hash": _env("ADMIN_PASSWORD_HASH"),
        "admin_username": _env("ADMIN_USERNAME"),
        "setup_token": _env("SETUP_TOKEN"),
        "cookie_secure": _env("COOKIE_SECURE"),
        # Only enable behind a proxy that overwrites X-Forwarded-For
        # (e.g. Cloudflare). By default the header is honoured only
        # from a loopback/private proxy peer, never from the client.
        "trust_x_forwarded_for": _env("TRUST_X_FORWARDED_FOR"),
        "central_url": (_env("CENTRAL_URL") or CENTRAL_URL).rstrip("/"),
        "connect_domain": _env("CONNECT_DOMAIN"),
        "reseller_domain": _env("RESELLER_DOMAIN"),
        # Key material for encrypting secrets stored in the DB (bot
        # token, undelivered secrets). It lives OUTSIDE the DB:
        # either this env var, or a 0600 key file next to the DB.
        "bot_secret_key": _env("BOT_SECRET_KEY"),
        "bot_secret_key_file": _env("BOT_SECRET_KEY_FILE"),
        "assets_dir": os.path.join(BASE_DIR, "assets"),
        "now_fn": time.time,
    }
    if overrides:
        cfg.update(overrides)
    return cfg



# --------------------------------------------------------------------------
# database schema + migration
# --------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    -- Who signed in: '' / the primary username = primary admin
    -- (always role admin); otherwise a panel_admins username.
    username TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'admin',
    last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS panel_admins (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    -- admin | operator | viewer (primary admin is not a row here)
    role TEXT NOT NULL DEFAULT 'viewer',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    ip TEXT NOT NULL,
    ts INTEGER NOT NULL,
    success INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS trial_identities (
    identity_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL,
    subject_id TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    sent_at INTEGER
);
CREATE TABLE IF NOT EXISTS bot_sessions (
    telegram_user_id TEXT PRIMARY KEY,
    state TEXT NOT NULL DEFAULT '',
    data_json TEXT NOT NULL DEFAULT '{}',
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS telegram_updates (
    scope TEXT NOT NULL DEFAULT 'main',
    update_id INTEGER NOT NULL,
    processed_at INTEGER NOT NULL,
    PRIMARY KEY(scope, update_id)
);
CREATE TABLE IF NOT EXISTS gateways (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    -- '' = master-panel gateway; otherwise owning reseller id.
    owner_reseller_id TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    -- SHA-256 hex of the Bearer credential; '' = none issued/revoked.
    credential_hash TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    server_ip TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    last_reported_domain TEXT NOT NULL DEFAULT '',
    last_reported_ip TEXT NOT NULL DEFAULT '',
    last_client_count INTEGER,
    usage_bytes INTEGER,
    last_reported_status TEXT NOT NULL DEFAULT '',
    config_version INTEGER NOT NULL DEFAULT 1,
    -- awaiting_join | pending_approval | approved | rejected
    approval_status TEXT NOT NULL DEFAULT 'awaiting_join',
    -- SHA-256 of the provisional (pre-approval) credential.
    provisional_credential_hash TEXT NOT NULL DEFAULT '',
    -- Encrypted provisional credential, so a join retry with the
    -- same code+instance (lost response) returns the same credential.
    provisional_credential_enc TEXT NOT NULL DEFAULT '',
    -- Encrypted final credential awaiting delivery+confirmation.
    pending_credential_enc TEXT NOT NULL DEFAULT '',
    join_requested_at INTEGER,
    approved_at INTEGER,
    rejected_at INTEGER,
    last_health_status TEXT NOT NULL DEFAULT '',
    last_health_message TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    last_error_at INTEGER,
    cpu_percent REAL,
    memory_percent REAL,
    disk_percent REAL,
    disk_free_mb REAL,
    -- Previous credential hash during rotation: valid only until
    -- the rotated credential is first used, then cleared.
    prev_credential_hash TEXT NOT NULL DEFAULT '',
    credential_rotated_at INTEGER,
    -- Panel-pushed node update directive (checksum-verified agent
    -- staging; applied by the installer/update command + restart).
    update_version TEXT NOT NULL DEFAULT '',
    update_url TEXT NOT NULL DEFAULT '',
    update_sha256 TEXT NOT NULL DEFAULT '',
    update_status TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    uptime_seconds INTEGER,
    last_applied_config_version INTEGER,
    joined_at INTEGER,
    last_heartbeat_at INTEGER,
    -- 1 once the automatic default logical node was created, so
    -- deleting it later does not resurrect it on every restart.
    default_node_done INTEGER NOT NULL DEFAULT 0,
    -- Last heartbeat usage stats (dns_queries/cache/relays/...),
    -- JSON object reported by the node agent.
    stats_json TEXT NOT NULL DEFAULT '{}',
    -- Monotonic cache-flush command sequence synced to the node;
    -- the agent flushes tenant DNS caches when it advances.
    cache_flush_seq INTEGER NOT NULL DEFAULT 0,
    -- Admin-editable connection-guide values (advanced settings);
    -- empty = derive from domain/server_ip.
    guide_primary TEXT NOT NULL DEFAULT '',
    guide_secondary TEXT NOT NULL DEFAULT '',
    guide_doh_url TEXT NOT NULL DEFAULT '',
    guide_public_ip TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    -- Logical node (tenant) living on a shared physical gateway.
    gateway_id TEXT NOT NULL REFERENCES gateways(id),
    tenant_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    plan TEXT NOT NULL DEFAULT 'gaming',
    -- JSON lists: SNI domains and registered user IPs/CIDRs that
    -- route to this logical node on the shared gateway.
    sni_domains TEXT NOT NULL DEFAULT '[]',
    registered_user_ips TEXT NOT NULL DEFAULT '[]',
    last_client_count INTEGER,
    usage_bytes INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS node_users (
    id TEXT PRIMARY KEY,
    -- Assigned user/customer account on one logical node.
    node_id TEXT NOT NULL REFERENCES nodes(id),
    customer TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'gaming',
    registered_ip TEXT NOT NULL DEFAULT '',
    traffic_cap_bytes INTEGER NOT NULL DEFAULT 0,
    max_clients INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER,
    enabled INTEGER NOT NULL DEFAULT 1,
    -- Per-user game download/update routing: 1 = open (download
    -- domains go through the service), 0 = closed (direct).
    -- Default open for every creation path and legacy rows.
    download_enabled INTEGER NOT NULL DEFAULT 1,
    -- '' = inherit global gaming categories; JSON list of enable_*
    -- keys = explicit per-user selection ('[]' = none).
    custom_policies TEXT NOT NULL DEFAULT '',
    auto_renew INTEGER NOT NULL DEFAULT 0,
    -- Owning reseller; NULL/'' = created directly by the admin.
    reseller_id TEXT NOT NULL DEFAULT '',
    sub_token_hash TEXT NOT NULL DEFAULT '',
    sub_token_enc TEXT NOT NULL DEFAULT '',
    reg_password_hash TEXT NOT NULL DEFAULT '',
    reg_password_enc TEXT NOT NULL DEFAULT '',
    usage_bytes INTEGER,
    last_client_count INTEGER,
    telegram_user_id TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'panel',
    note TEXT NOT NULL DEFAULT '',
    -- '' | daily | weekly | monthly, synced to the node client.
    traffic_reset_cycle TEXT NOT NULL DEFAULT '',
    -- Last manual usage reset; synced so the node zeroes its own
    -- cumulative counter instead of reporting the old total back.
    usage_reset_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(node_id, username)
);
CREATE TABLE IF NOT EXISTS resellers (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    brand_name TEXT NOT NULL DEFAULT '',
    neon_color TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    -- Caps: 0 = unlimited. expires_at = reseller time cap.
    max_users INTEGER NOT NULL DEFAULT 0,
    traffic_cap_bytes INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER,
    allowed_plans TEXT NOT NULL DEFAULT '[]',
    -- master = admin-assigned master nodes; own = reseller gateways.
    node_mode TEXT NOT NULL DEFAULT 'master',
    -- Own sales bot (token encrypted, never shown; runtime wiring is
    -- separate from storing the reseller's bot identity).
    bot_token_enc TEXT NOT NULL DEFAULT '',
    bot_username TEXT NOT NULL DEFAULT '',
    telegram_user_id TEXT NOT NULL DEFAULT '',
    bot_enabled INTEGER NOT NULL DEFAULT 0,
    bot_card_number TEXT NOT NULL DEFAULT '',
    bot_card_holder TEXT NOT NULL DEFAULT '',
    bot_support TEXT NOT NULL DEFAULT '',
    bot_welcome TEXT NOT NULL DEFAULT '',
    bot_rules TEXT NOT NULL DEFAULT '',
    bot_faq TEXT NOT NULL DEFAULT '',
    bot_admin_telegram_id TEXT NOT NULL DEFAULT '',
    bot_trial_days INTEGER NOT NULL DEFAULT 0,
    bot_trial_plan TEXT NOT NULL DEFAULT 'gaming',
    bot_gateways_enc TEXT NOT NULL DEFAULT '',
    bot_referral_percent INTEGER NOT NULL DEFAULT 0,
    bot_banner TEXT NOT NULL DEFAULT '',
    bot_pause_dns INTEGER NOT NULL DEFAULT 0,
    bot_webhook_secret_hash TEXT NOT NULL DEFAULT '',
    bot_webhook_secret_hash_prev TEXT NOT NULL DEFAULT '',
    bot_webhook_status TEXT NOT NULL DEFAULT '',
    bot_webhook_error TEXT NOT NULL DEFAULT '',
    bot_webhook_checked_at INTEGER,
    -- Subscription-page theme + custom domain (own users only).
    sub_slogan TEXT NOT NULL DEFAULT '',
    sub_logo_data TEXT NOT NULL DEFAULT '',
    sub_theme_mode TEXT NOT NULL DEFAULT 'dark',
    sub_bg_color TEXT NOT NULL DEFAULT '',
    sub_domain TEXT,
    sub_domain_status TEXT NOT NULL DEFAULT 'none',
    sub_domain_token TEXT NOT NULL DEFAULT '',
    sub_domain_checked_at INTEGER,
    sub_tls_status TEXT NOT NULL DEFAULT 'manual',
    sub_domain_detail TEXT NOT NULL DEFAULT '',
    sub_locked INTEGER NOT NULL DEFAULT 0,
    active_theme_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reseller_wallets (
    reseller_id TEXT PRIMARY KEY REFERENCES resellers(id),
    -- legacy = pre-PAYG reseller, exempt until admin converts;
    -- trial = free trial window; payg = Pay as you go.
    billing_mode TEXT NOT NULL DEFAULT 'legacy',
    balance_micro INTEGER NOT NULL DEFAULT 0,
    trial_ends_at INTEGER,
    last_billed_at INTEGER NOT NULL DEFAULT 0,
    suspended INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reseller_wallet_tx (
    id TEXT PRIMARY KEY,
    reseller_id TEXT NOT NULL REFERENCES resellers(id),
    amount_micro INTEGER NOT NULL,
    balance_after_micro INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT '',
    order_id TEXT NOT NULL DEFAULT '',
    period_start INTEGER,
    period_end INTEGER,
    detail TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_reseller_wallet_order
    ON reseller_wallet_tx(order_id, kind) WHERE order_id<>'';
CREATE INDEX IF NOT EXISTS idx_reseller_wallet_tx_user
    ON reseller_wallet_tx(reseller_id, created_at);
CREATE TABLE IF NOT EXISTS reseller_user_billing (
    user_id TEXT PRIMARY KEY,
    reseller_id TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    ended_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_reseller_user_billing_reseller
    ON reseller_user_billing(reseller_id, started_at, ended_at);
CREATE TABLE IF NOT EXISTS sales_gift_codes (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL DEFAULT 'main',
    code TEXT NOT NULL,
    amount INTEGER NOT NULL DEFAULT 0,
    max_uses INTEGER NOT NULL DEFAULT 1,
    used_count INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    UNIQUE(owner, code)
);
CREATE TABLE IF NOT EXISTS sales_gift_redemptions (
    code_id TEXT NOT NULL,
    telegram_user_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(code_id, telegram_user_id)
);
CREATE TABLE IF NOT EXISTS sub_themes (
    id TEXT PRIMARY KEY,
    owner_type TEXT NOT NULL DEFAULT 'admin',
    reseller_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    html TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reseller_nodes (
    reseller_id TEXT NOT NULL REFERENCES resellers(id),
    node_id TEXT NOT NULL REFERENCES nodes(id),
    PRIMARY KEY(reseller_id, node_id)
);
CREATE TABLE IF NOT EXISTS reseller_sessions (
    token_hash TEXT PRIMARY KEY,
    reseller_id TEXT NOT NULL REFERENCES resellers(id),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS node_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    gateway_id TEXT NOT NULL DEFAULT '',
    node_id TEXT NOT NULL DEFAULT '',
    event TEXT NOT NULL,
    -- Human detail only; never a join code or credential.
    detail TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    ts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS gateway_join_codes (
    id TEXT PRIMARY KEY,
    gateway_id TEXT NOT NULL REFERENCES gateways(id),
    -- SHA-256 hex of the one-time join code; the raw code is shown
    -- to the master exactly once and never stored.
    code_hash TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sales_offers (
    id TEXT PRIMARY KEY,
    -- owner: 'main' (central bot) or a reseller id (their own bot).
    owner TEXT NOT NULL DEFAULT 'main',
    -- kind: 'dns' subscription or 'reseller' account (main only).
    kind TEXT NOT NULL DEFAULT 'dns',
    title_fa TEXT NOT NULL DEFAULT '',
    title_en TEXT NOT NULL DEFAULT '',
    plan TEXT NOT NULL DEFAULT 'gaming',
    allowed_plans TEXT NOT NULL DEFAULT '[]',
    duration_months INTEGER NOT NULL DEFAULT 0,
    duration_days INTEGER NOT NULL DEFAULT 0,
    traffic_cap_bytes INTEGER NOT NULL DEFAULT 0,
    max_users INTEGER NOT NULL DEFAULT 0,
    max_clients INTEGER NOT NULL DEFAULT 0,
    price INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    sort INTEGER NOT NULL DEFAULT 0,
    stock_limit INTEGER NOT NULL DEFAULT 0,
    category TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sales_orders (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL DEFAULT 'main',
    kind TEXT NOT NULL DEFAULT 'dns',
    offer_id TEXT NOT NULL DEFAULT '',
    offer_title TEXT NOT NULL DEFAULT '',
    offer_snapshot TEXT NOT NULL DEFAULT '',
    telegram_user_id TEXT NOT NULL DEFAULT '',
    telegram_username TEXT NOT NULL DEFAULT '',
    price INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    receipt_file_id TEXT NOT NULL DEFAULT '',
    receipt_kind TEXT NOT NULL DEFAULT '',
    receipt_text TEXT NOT NULL DEFAULT '',
    reject_reason TEXT NOT NULL DEFAULT '',
    receipt_resubmits INTEGER NOT NULL DEFAULT 0,
    renew_user_id TEXT NOT NULL DEFAULT '',
    renew_reseller_id TEXT NOT NULL DEFAULT '',
    provisioned_user_id TEXT NOT NULL DEFAULT '',
    provisioned_reseller_id TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    decided_at INTEGER,
    delivered_at INTEGER,
    trust_posted_at INTEGER,
    delivery_error TEXT NOT NULL DEFAULT '',
    payment_method TEXT NOT NULL DEFAULT 'card',
    -- Split payment (wallet + card/gateway): wallet_amount is
    -- deducted from the buyer wallet at order creation and held
    -- while wallet_reserved=1 (refunded exactly once on
    -- reject/expiry, consumed on approve); external_amount is
    -- what card/gateway actually collects. Plain orders carry
    -- wallet_amount=0, external_amount=price; a full-wallet
    -- order carries wallet_amount=price, external_amount=0.
    wallet_amount INTEGER NOT NULL DEFAULT 0,
    external_amount INTEGER NOT NULL DEFAULT 0,
    wallet_reserved INTEGER NOT NULL DEFAULT 0,
    gateway_ref TEXT NOT NULL DEFAULT '',
    gateway_txn TEXT NOT NULL DEFAULT '',
    discount_code TEXT NOT NULL DEFAULT '',
    discount_amount INTEGER NOT NULL DEFAULT 0,
    -- 1 while this order holds one reserved use of discount_code
    -- (counted in sales_discounts.used_count from creation, so a
    -- pending order cannot be bypassed past max_uses; released on
    -- reject/expiry, kept on approve).
    discount_reserved INTEGER NOT NULL DEFAULT 0,
    -- When the current receipt was submitted; the auto-approve
    -- timer runs from here, not from created_at, so a resubmitted
    -- receipt waits the full review window again.
    receipt_submitted_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sales_bot_users (
    scope TEXT NOT NULL,
    telegram_user_id TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    lang TEXT NOT NULL DEFAULT 'fa',
    rules_version TEXT NOT NULL DEFAULT '',
    rules_accepted_at INTEGER,
    blocked INTEGER NOT NULL DEFAULT 0,
    balance INTEGER NOT NULL DEFAULT 0,
    referrer_id TEXT NOT NULL DEFAULT '',
    first_seen_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(scope, telegram_user_id)
);
CREATE TABLE IF NOT EXISTS sales_bot_sessions (
    scope TEXT NOT NULL,
    telegram_user_id TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT '',
    data_json TEXT NOT NULL DEFAULT '{}',
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(scope, telegram_user_id)
);
CREATE TABLE IF NOT EXISTS dns_trial_claims (
    scope TEXT NOT NULL,
    telegram_user_id TEXT NOT NULL,
    user_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    PRIMARY KEY(scope, telegram_user_id)
);
CREATE TABLE IF NOT EXISTS sales_reminders (
    subject_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT 'main',
    telegram_user_id TEXT NOT NULL DEFAULT '',
    days_before INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    sent_at INTEGER NOT NULL,
    PRIMARY KEY(subject_type, subject_id, days_before, expires_at)
);
CREATE TABLE IF NOT EXISTS sales_discounts (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL DEFAULT 'main',
    code TEXT NOT NULL,
    percent INTEGER NOT NULL DEFAULT 0,
    amount INTEGER NOT NULL DEFAULT 0,
    max_uses INTEGER NOT NULL DEFAULT 0,
    used_count INTEGER NOT NULL DEFAULT 0,
    starts_at INTEGER,
    expires_at INTEGER,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    UNIQUE(owner, code)
);
CREATE TABLE IF NOT EXISTS sales_invite_codes (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    max_uses INTEGER NOT NULL DEFAULT 0,
    used_count INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sales_wallet_tx (
    id TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    telegram_user_id TEXT NOT NULL,
    amount INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT '',
    order_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sales_tickets (
    id TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    telegram_user_id TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL DEFAULT '',
    has_photo INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    created_at INTEGER NOT NULL,
    answered_at INTEGER,
    answered_by TEXT NOT NULL DEFAULT '',
    department TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS sales_bot_config (
    scope TEXT PRIMARY KEY,
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sales_bot_admins (
    scope TEXT NOT NULL,
    telegram_user_id TEXT NOT NULL,
    added_by TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    PRIMARY KEY(scope, telegram_user_id)
);
CREATE TABLE IF NOT EXISTS sales_admin_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sales_admin_log_scope
    ON sales_admin_log(scope, created_at);
CREATE TABLE IF NOT EXISTS miniapp_sessions (
    token_hash TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    telegram_user_id TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    csrf_hash TEXT NOT NULL,
    init_hash TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS miniapp_idempotency (
    scope TEXT NOT NULL,
    telegram_user_id TEXT NOT NULL,
    idem_key TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(scope, telegram_user_id, idem_key)
);
CREATE TABLE IF NOT EXISTS sales_scheduled_broadcasts (
    id TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    audience TEXT NOT NULL DEFAULT 'dns',
    text TEXT NOT NULL,
    send_at INTEGER NOT NULL,
    sent_at INTEGER,
    sent_count INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sales_message_log (
    scope TEXT NOT NULL,
    telegram_user_id TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sales_message_log_user
    ON sales_message_log(scope, telegram_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sales_tickets_scope
    ON sales_tickets(scope, status, created_at);
CREATE INDEX IF NOT EXISTS idx_sales_wallet_user
    ON sales_wallet_tx(scope, telegram_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sales_offers_owner
    ON sales_offers(owner, kind, enabled, sort);
CREATE INDEX IF NOT EXISTS idx_sales_orders_owner
    ON sales_orders(owner, status, created_at);
CREATE INDEX IF NOT EXISTS idx_sales_orders_user
    ON sales_orders(owner, telegram_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_attempts ON attempts(kind, ip, ts);
CREATE INDEX IF NOT EXISTS idx_notifications_status ON admin_notifications(status, created_at);
CREATE INDEX IF NOT EXISTS idx_gateways_credential ON gateways(credential_hash);
CREATE INDEX IF NOT EXISTS idx_nodes_gateway ON nodes(gateway_id, created_at);
CREATE INDEX IF NOT EXISTS idx_gateway_join_codes_gateway ON gateway_join_codes(gateway_id, created_at);
CREATE INDEX IF NOT EXISTS idx_node_users_node ON node_users(node_id, created_at);
CREATE INDEX IF NOT EXISTS idx_node_events_gateway ON node_events(gateway_id, ts);
CREATE INDEX IF NOT EXISTS idx_reseller_nodes_node ON reseller_nodes(node_id);
"""


def _migrate_gaming_only(conn):
    """Migrate every stored plan value to gaming-only, in place.

    Idempotent and safe on a fresh DB. Covers all tables with a plan
    or allowed_plans column, the pricing/trial/plan-rule settings,
    and pending sales-order offer snapshots, so no retired
    social/combined profile can be shown, sold or synced again.
    An explicit empty reseller allowed_plans (admin allowed nothing)
    is preserved; a legacy social/combined-only allowance becomes
    gaming. Caller commits.
    """
    for table in ("nodes", "node_users", "sales_offers"):
        cols = {row[1] for row in conn.execute(
            "PRAGMA table_info(%s)" % table).fetchall()}
        if "plan" in cols:
            conn.execute(
                "UPDATE %s SET plan='gaming' WHERE plan<>'gaming'"
                % table)
        if "allowed_plans" in cols:
            for row in conn.execute(
                    "SELECT id, allowed_plans FROM %s" % table).fetchall():
                allowed = json.dumps(normalize_allowed_plans(
                    row[1], fallback="gaming"))
                if allowed != row[1]:
                    conn.execute(
                        "UPDATE %s SET allowed_plans=? WHERE id=?"
                        % table, (allowed, row[0]))
    reseller_cols = {row[1] for row in conn.execute(
        "PRAGMA table_info(resellers)").fetchall()}
    if "bot_trial_plan" in reseller_cols:
        conn.execute(
            "UPDATE resellers SET bot_trial_plan='gaming' "
            "WHERE bot_trial_plan<>'gaming'")
    if "allowed_plans" in reseller_cols:
        for row in conn.execute(
                "SELECT id, allowed_plans FROM resellers").fetchall():
            raw = row[1]
            if raw is None or (isinstance(raw, str)
                               and not raw.strip()):
                allowed = ["gaming"]  # legacy empty meant "all plans"
            else:
                allowed = normalize_allowed_plans(raw, allow_empty=True)
            if json.dumps(allowed) != raw:
                conn.execute(
                    "UPDATE resellers SET allowed_plans=? WHERE id=?",
                    (json.dumps(allowed), row[0]))
    # Pending/approved sales orders: the offer snapshot is what
    # provisioning reads, so it migrates too; a generated offer
    # title naming a retired plan is relabelled gaming.
    order_cols = {row[1] for row in conn.execute(
        "PRAGMA table_info(sales_orders)").fetchall()}
    if "offer_snapshot" in order_cols:
        for row in conn.execute(
                "SELECT id, offer_title, offer_snapshot "
                "FROM sales_orders").fetchall():
            snapshot, title = row[2], row[1] or ""
            try:
                offer = json.loads(snapshot) if snapshot else None
            except Exception:
                offer = None
            if isinstance(offer, dict):
                if "plan" in offer:
                    offer["plan"] = "gaming"
                if "allowed_plans" in offer:
                    offer["allowed_plans"] = json.dumps(
                        normalize_allowed_plans(
                            offer.get("allowed_plans"),
                            fallback="gaming"))
                snapshot = json.dumps(offer, ensure_ascii=False)
            for legacy_label, gaming_label in (
                    ("شبکه‌های اجتماعی", "گیمینگ"),
                    ("ترکیبی", "گیمینگ"),
                    ("Social networks", "Gaming"),
                    ("Combined", "Gaming")):
                if title.startswith(legacy_label):
                    title = gaming_label + title[len(legacy_label):]
                    break
            if title != (row[1] or "") or snapshot != row[2]:
                conn.execute(
                    "UPDATE sales_orders SET offer_title=?, "
                    "offer_snapshot=? WHERE id=?",
                    (title, snapshot, row[0]))
    # Settings rows (only rewrite rows that exist).
    def _setting(key):
        row = conn.execute(
            "SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def _rewrite(key, value):
        if _setting(key) != value:
            conn.execute(
                "UPDATE settings SET value=? WHERE key=?",
                (value, key))

    if _setting("dns_sales_trial_plan") is not None:
        _rewrite("dns_sales_trial_plan", "gaming")
    raw = _setting("bot_trial_allowed_plans")
    if raw is not None:
        _rewrite("bot_trial_allowed_plans", json.dumps(
            normalize_allowed_plans(raw, fallback="gaming")))
    raw = _setting("plan_rules_json")
    if raw:
        try:
            definitions = normalize_plan_definitions(raw)
        except Exception:
            # Salvage the gaming toggles from a definition carrying
            # an unknown/locked key instead of losing them all.
            definitions = {"gaming": list(PLAN_POLICY_KEYS)}
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                for plan in ("gaming", "combined"):
                    keys = parsed.get(plan)
                    if isinstance(keys, list):
                        definitions = {"gaming": [
                            k for k in PLAN_POLICY_KEYS
                            if k in [str(v).strip() for v in keys]]}
                        break
        _rewrite("plan_rules_json",
                 json.dumps(definitions, ensure_ascii=False))
    raw = _setting("bot_offers_json")
    if raw:
        try:
            offers = validate_bot_offers(json.loads(raw))
        except Exception:
            offers = None
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = None
            if isinstance(parsed, list):
                salvaged, seen_ids = [], set()
                for item in parsed:
                    if not isinstance(item, dict):
                        continue
                    plans = normalize_allowed_plans(
                        item.get("plans"), allow_empty=True)
                    if not plans:
                        continue
                    card = dict(item, plans=plans)
                    base_id = str(card.get("id") or "offer")[:64]
                    offer_id, suffix = base_id, 2
                    while offer_id in seen_ids:
                        offer_id = "%s-%d" % (base_id, suffix)
                        suffix += 1
                    card["id"] = offer_id
                    seen_ids.add(offer_id)
                    salvaged.append(card)
                try:
                    offers = validate_bot_offers(salvaged)
                except Exception:
                    offers = None
        if offers is not None:
            _rewrite("bot_offers_json",
                     json.dumps(offers, ensure_ascii=False))
    raw = _setting("bot_plans_json")
    if raw:
        try:
            plans = validate_bot_plans(json.loads(raw))
        except Exception:
            plans = None
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = None
            if isinstance(parsed, list):
                known = [item for item in parsed
                         if isinstance(item, dict)
                         and normalize_plan(item.get("plan"))]
                try:
                    plans = validate_bot_plans(known) if known else None
                except Exception:
                    plans = None
        if plans is not None:
            _rewrite("bot_plans_json",
                     json.dumps(plans, ensure_ascii=False))




CURRENT_TABLES = {
    "settings", "sessions", "attempts", "trial_identities",
    "admin_notifications", "bot_sessions", "telegram_updates",
    "gateways", "nodes", "node_users", "resellers", "sub_themes",
    "reseller_nodes", "reseller_sessions", "node_events",
    "gateway_join_codes", "sales_offers", "sales_orders",
    "sales_bot_users", "sales_bot_sessions", "dns_trial_claims",
    "sales_reminders", "sales_discounts",
    "sales_wallet_tx", "sales_tickets", "sales_invite_codes",
    "sales_bot_config", "sales_bot_admins", "sales_admin_log",
    "sales_scheduled_broadcasts", "reseller_wallets",
    "reseller_wallet_tx", "reseller_user_billing",
    "sales_gift_codes", "sales_gift_redemptions", "sales_message_log",
    "miniapp_sessions", "miniapp_idempotency", "panel_admins",
}


def _drop_retired_tables(conn):
    """Drop tables from retired panel models.

    The panel database is owned by this app; anything outside the
    current schema is leftover from a retired model and is removed
    so an upgraded host carries no trace of it. Back up before
    upgrading, as the release notes say.
    """
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    for (name,) in rows:
        if name not in CURRENT_TABLES and name != "sqlite_sequence":
            conn.execute('DROP TABLE IF EXISTS "%s"' % name.replace('"', ""))
    # Retired subject column in tables that survive: rename the one
    # unknown column to subject_id, preserving its values.
    for table, known in (
            ("trial_identities",
             {"identity_hash", "kind", "subject_id", "created_at"}),
            ("admin_notifications",
             {"id", "event", "subject_id", "text", "status", "error",
              "created_at", "sent_at"})):
        cols = [row[1] for row in conn.execute(
            "PRAGMA table_info(%s)" % table).fetchall()]
        unknown = [c for c in cols if c not in known]
        if "subject_id" not in cols and len(unknown) == 1:
            conn.execute(
                'ALTER TABLE %s RENAME COLUMN "%s" TO subject_id'
                % (table, unknown[0].replace('"', "")))


def migrate_db(conn):
    """Create the schema and upgrade an older DB in place. Idempotent."""
    conn.executescript(SCHEMA)
    _drop_retired_tables(conn)
    # gateways: approval/health columns (added with pending-approval)
    gateway_cols = {row[1] for row in
                    conn.execute("PRAGMA table_info(gateways)").fetchall()}
    for name, definition in (
            ("approval_status",
             "TEXT NOT NULL DEFAULT 'awaiting_join'"),
            ("provisional_credential_hash", "TEXT NOT NULL DEFAULT ''"),
            ("provisional_credential_enc", "TEXT NOT NULL DEFAULT ''"),
            ("pending_credential_enc", "TEXT NOT NULL DEFAULT ''"),
            ("join_requested_at", "INTEGER"),
            ("approved_at", "INTEGER"),
            ("rejected_at", "INTEGER"),
            ("last_health_status", "TEXT NOT NULL DEFAULT ''"),
            ("last_health_message", "TEXT NOT NULL DEFAULT ''"),
            ("last_error", "TEXT NOT NULL DEFAULT ''"),
            ("last_error_at", "INTEGER"),
            ("cpu_percent", "REAL"),
            ("memory_percent", "REAL"),
            ("uptime_seconds", "INTEGER"),
            ("last_applied_config_version", "INTEGER"),
            ("disk_percent", "REAL"),
            ("disk_free_mb", "REAL"),
            ("prev_credential_hash", "TEXT NOT NULL DEFAULT ''"),
            ("credential_rotated_at", "INTEGER"),
            ("update_version", "TEXT NOT NULL DEFAULT ''"),
            ("update_url", "TEXT NOT NULL DEFAULT ''"),
            ("update_sha256", "TEXT NOT NULL DEFAULT ''"),
            ("update_status", "TEXT NOT NULL DEFAULT ''"),
            ("arch", "TEXT NOT NULL DEFAULT ''"),
            ("stats_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("guide_primary", "TEXT NOT NULL DEFAULT ''"),
            ("guide_secondary", "TEXT NOT NULL DEFAULT ''"),
            ("guide_doh_url", "TEXT NOT NULL DEFAULT ''"),
            ("guide_public_ip", "TEXT NOT NULL DEFAULT ''"),
            ("owner_reseller_id", "TEXT NOT NULL DEFAULT ''"),
            ("cache_flush_seq", "INTEGER NOT NULL DEFAULT 0")):
        if gateway_cols and name not in gateway_cols:
            conn.execute("ALTER TABLE gateways ADD COLUMN %s %s"
                         % (name, definition))
    if gateway_cols:
        # Gateways joined before approval existed keep working.
        conn.execute(
            "UPDATE gateways SET approval_status='approved' "
            "WHERE credential_hash<>'' "
            "AND approval_status='awaiting_join'")
    user_cols = {row[1] for row in
                 conn.execute("PRAGMA table_info(node_users)").fetchall()}
    download_column_missing = bool(user_cols) and \
        "download_enabled" not in user_cols
    if user_cols and "reseller_id" not in user_cols:
        conn.execute("ALTER TABLE node_users ADD COLUMN reseller_id "
                     "TEXT NOT NULL DEFAULT ''")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_node_users_reseller "
                 "ON node_users(reseller_id)")
    for table, columns in (
            ("gateways", (
                ("default_node_done",
                 "INTEGER NOT NULL DEFAULT 0"),)),
            ("resellers", (
                ("sub_slogan", "TEXT NOT NULL DEFAULT ''"),
                ("sub_logo_data", "TEXT NOT NULL DEFAULT ''"),
                ("sub_theme_mode", "TEXT NOT NULL DEFAULT 'dark'"),
                ("sub_bg_color", "TEXT NOT NULL DEFAULT ''"),
                ("sub_domain", "TEXT"),
                ("sub_domain_status", "TEXT NOT NULL DEFAULT 'none'"),
                ("sub_domain_token", "TEXT NOT NULL DEFAULT ''"),
                ("sub_domain_checked_at", "INTEGER"),
                ("sub_tls_status", "TEXT NOT NULL DEFAULT 'manual'"),
                ("sub_domain_detail", "TEXT NOT NULL DEFAULT ''"),
                ("sub_locked", "INTEGER NOT NULL DEFAULT 0"),
                ("active_theme_id", "TEXT NOT NULL DEFAULT ''"),
                ("telegram_user_id", "TEXT NOT NULL DEFAULT ''"),
                ("bot_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("bot_card_number", "TEXT NOT NULL DEFAULT ''"),
                ("bot_card_holder", "TEXT NOT NULL DEFAULT ''"),
                ("bot_support", "TEXT NOT NULL DEFAULT ''"),
                ("bot_welcome", "TEXT NOT NULL DEFAULT ''"),
                ("bot_rules", "TEXT NOT NULL DEFAULT ''"),
                ("bot_faq", "TEXT NOT NULL DEFAULT ''"),
                ("bot_admin_telegram_id",
                 "TEXT NOT NULL DEFAULT ''"),
                ("bot_trial_days", "INTEGER NOT NULL DEFAULT 0"),
                ("bot_trial_plan",
                 "TEXT NOT NULL DEFAULT 'gaming'"),
                ("bot_gateways_enc",
                 "TEXT NOT NULL DEFAULT ''"),
                ("bot_referral_percent",
                 "INTEGER NOT NULL DEFAULT 0"),
                ("bot_banner", "TEXT NOT NULL DEFAULT ''"),
                ("bot_pause_dns",
                 "INTEGER NOT NULL DEFAULT 0"),
                ("bot_webhook_secret_hash",
                 "TEXT NOT NULL DEFAULT ''"),
                ("bot_webhook_secret_hash_prev",
                 "TEXT NOT NULL DEFAULT ''"),
                ("bot_webhook_status", "TEXT NOT NULL DEFAULT ''"),
                ("bot_webhook_error", "TEXT NOT NULL DEFAULT ''"),
                ("bot_webhook_checked_at", "INTEGER"),
                ("node_mode", "TEXT NOT NULL DEFAULT 'master'"))),
            ("sales_orders", (
                ("offer_snapshot", "TEXT NOT NULL DEFAULT ''"),
                ("payment_method",
                 "TEXT NOT NULL DEFAULT 'card'"),
                ("wallet_amount",
                 "INTEGER NOT NULL DEFAULT 0"),
                ("external_amount",
                 "INTEGER NOT NULL DEFAULT 0"),
                ("wallet_reserved",
                 "INTEGER NOT NULL DEFAULT 0"),
                ("gateway_ref", "TEXT NOT NULL DEFAULT ''"),
                ("gateway_txn", "TEXT NOT NULL DEFAULT ''"),
                ("discount_code", "TEXT NOT NULL DEFAULT ''"),
                ("discount_amount",
                 "INTEGER NOT NULL DEFAULT 0"),
                ("discount_reserved",
                 "INTEGER NOT NULL DEFAULT 0"),
                ("receipt_submitted_at", "INTEGER"),
                ("trust_posted_at", "INTEGER"))),
            ("sales_bot_users", (
                ("balance", "INTEGER NOT NULL DEFAULT 0"),
                ("referrer_id", "TEXT NOT NULL DEFAULT ''"))),
            ("sales_discounts", (
                ("starts_at", "INTEGER"),)),
            ("sales_offers", (
                ("stock_limit", "INTEGER NOT NULL DEFAULT 0"),
                ("category", "TEXT NOT NULL DEFAULT ''"),)),
            ("sales_tickets", (
                ("answered_by", "TEXT NOT NULL DEFAULT ''"),
                ("department", "TEXT NOT NULL DEFAULT ''"),)),
            ("node_users", (
                ("sub_token_hash", "TEXT NOT NULL DEFAULT ''"),
                ("sub_token_enc", "TEXT NOT NULL DEFAULT ''"),
                ("reg_password_hash", "TEXT NOT NULL DEFAULT ''"),
                ("reg_password_enc", "TEXT NOT NULL DEFAULT ''"),
                ("telegram_user_id", "TEXT NOT NULL DEFAULT ''"),
                ("source", "TEXT NOT NULL DEFAULT 'panel'"),
                # Legacy users migrate to download-open (the new
                # default); only an explicit 0 stays closed.
                ("download_enabled",
                 "INTEGER NOT NULL DEFAULT 1"),
                ("auto_renew",
                 "INTEGER NOT NULL DEFAULT 0"),
                ("note", "TEXT NOT NULL DEFAULT ''"),
                ("traffic_reset_cycle",
                 "TEXT NOT NULL DEFAULT ''"),
                ("usage_reset_at",
                 "INTEGER NOT NULL DEFAULT 0"),
                ("custom_policies",
                 "TEXT NOT NULL DEFAULT ''"))),
            ("sessions", (
                ("username", "TEXT NOT NULL DEFAULT ''"),
                ("role", "TEXT NOT NULL DEFAULT 'admin'"),
                ("last_seen", "INTEGER")))):
        cols = {row[1] for row in conn.execute(
            "PRAGMA table_info(%s)" % table).fetchall()}
        for name, definition in columns:
            if cols and name not in cols:
                conn.execute("ALTER TABLE %s ADD COLUMN %s %s"
                             % (table, name, definition))
    # Split-payment backfill: legacy orders collected the whole
    # price externally. Only rows with no wallet share and no
    # external share recorded are touched, so a new full-wallet
    # order (wallet_amount=price, external_amount=0) and every
    # split order survive re-running the migration unchanged.
    conn.execute(
        "UPDATE sales_orders SET external_amount=price "
        "WHERE wallet_amount=0 AND external_amount=0 AND price>0")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS "
                 "idx_resellers_sub_domain ON resellers(sub_domain)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_gateways_owner "
                 "ON gateways(owner_reseller_id)")
    # One gateway payment must never approve two orders: a
    # gateway_txn is unique per (owner, payment_method). Repair
    # pre-existing duplicates first (keep the approved/earliest
    # order's txn, suffix the rest so the audit trail survives),
    # then enforce it with a partial unique index.
    for _owner, _method, _txn in conn.execute(
            "SELECT owner,payment_method,gateway_txn "
            "FROM sales_orders WHERE gateway_txn<>'' "
            "GROUP BY owner,payment_method,gateway_txn "
            "HAVING COUNT(*)>1").fetchall():
        _rows = conn.execute(
            "SELECT id FROM sales_orders WHERE owner=? AND "
            "payment_method=? AND gateway_txn=? "
            "ORDER BY (status='approved') DESC,created_at,id",
            (_owner, _method, _txn)).fetchall()
        for _row in _rows[1:]:
            _candidate = "%s#dup-%s" % (_txn, _row[0])
            while conn.execute(
                    "SELECT 1 FROM sales_orders WHERE owner=? AND "
                    "payment_method=? AND gateway_txn=?",
                    (_owner, _method, _candidate)).fetchone():
                _candidate += "#dup"
            conn.execute(
                "UPDATE sales_orders SET gateway_txn=? WHERE id=?",
                (_candidate, _row[0]))
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS "
        "idx_sales_orders_gateway_txn ON sales_orders"
        "(owner,payment_method,gateway_txn) "
        "WHERE gateway_txn<>''")
    conn.execute("UPDATE resellers SET node_mode='master' "
                 "WHERE node_mode NOT IN ('master','own')")
    # Existing gateways (incl. approved/online ones created before
    # auto logical nodes) get their default node so user creation
    # and node counters see them immediately after update.
    import time as _time
    _now = int(_time.time())
    for _gw in conn.execute("SELECT * FROM gateways WHERE approval_status='approved'").fetchall():
        if _gw["default_node_done"]:
            continue
        if conn.execute(
                "SELECT 1 FROM node_events WHERE gateway_id=? "
                "AND event='logical_node_deleted'",
                (_gw["id"],)).fetchone():
            conn.execute(
                "UPDATE gateways SET default_node_done=1 WHERE id=?",
                (_gw["id"],))
            continue
        if conn.execute(
                "SELECT 1 FROM nodes WHERE gateway_id=?",
                (_gw["id"],)).fetchone():
            conn.execute(
                "UPDATE gateways SET default_node_done=1 WHERE id=?",
                (_gw["id"],))
        else:
            _slug = re.sub(r"[^a-z0-9]+", "-",
                           _gw["name"].lower()).strip("-")
            conn.execute(
                "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
                "created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), _gw["id"],
                 "%s-%s" % (_slug[:40] or "node", secrets.token_hex(3)),
                 _gw["name"], "gaming", _now, _now))
            conn.execute(
                "UPDATE gateways SET default_node_done=1 WHERE id=?",
                (_gw["id"],))
    # Normalise any legacy/partial download flag: missing or
    # non-zero means open, only an explicit 0 means closed.
    conn.execute(
        "UPDATE node_users SET download_enabled="
        "CASE WHEN download_enabled=0 THEN 0 ELSE 1 END")
    if download_column_missing:
        # Legacy users just became download-open: force every node
        # to pull a fresh snapshot (a same-version snapshot is
        # ignored by the agent, so without this bump the new
        # default would not reach nodes until an unrelated edit).
        gateway_cols_now = {row[1] for row in conn.execute(
            "PRAGMA table_info(gateways)").fetchall()}
        if "config_version" in gateway_cols_now:
            conn.execute(
                "UPDATE gateways "
                "SET config_version=config_version+1")
    upd_cols = {row[1] for row in conn.execute(
        "PRAGMA table_info(telegram_updates)").fetchall()}
    if upd_cols and "scope" not in upd_cols:
        conn.execute(
            "CREATE TABLE telegram_updates_new ("
            "scope TEXT NOT NULL DEFAULT 'main',"
            "update_id INTEGER NOT NULL,"
            "processed_at INTEGER NOT NULL,"
            "PRIMARY KEY(scope, update_id))")
        conn.execute(
            "INSERT OR IGNORE INTO telegram_updates_new"
            "(scope,update_id,processed_at) "
            "SELECT 'main',update_id,processed_at "
            "FROM telegram_updates")
        conn.execute("DROP TABLE telegram_updates")
        conn.execute(
            "ALTER TABLE telegram_updates_new "
            "RENAME TO telegram_updates")
    attempt_cols = {row[1] for row in
                    conn.execute("PRAGMA table_info(attempts)").fetchall()}
    if "subject" not in attempt_cols:
        conn.execute("ALTER TABLE attempts ADD COLUMN subject "
                     "TEXT NOT NULL DEFAULT ''")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_attempts_subject "
                 "ON attempts(kind, subject, ts)")
    # PAYG migration is deliberately conservative: every reseller
    # that already exists becomes legacy/exempt with a zero wallet,
    # so an upgrade never suddenly suspends or charges them. Only
    # panels bought/trialled after this version (or converted by
    # the admin) are billed. Existing users get billing segments
    # starting at their creation time for a later conversion.
    _now = int(time.time())
    conn.execute(
        "INSERT OR IGNORE INTO reseller_wallets(reseller_id,"
        "billing_mode,balance_micro,last_billed_at,created_at,"
        "updated_at) SELECT id,'legacy',0,?, ?,? FROM resellers",
        (_now, _now, _now))
    conn.execute(
        "INSERT OR IGNORE INTO reseller_user_billing(user_id,"
        "reseller_id,started_at) SELECT id,reseller_id,created_at "
        "FROM node_users WHERE reseller_id<>''")
    _migrate_gaming_only(conn)
    conn.commit()
    # Discount reservations + receipt timer backfill (idempotent,
    # serialized so two processes migrating at once cannot count a
    # legacy pending order twice): pending orders created before
    # reservations existed hold their discount use from now on, and
    # a receipt already on file counts as submitted at its last
    # update (the resubmit time for a replaced receipt).
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "UPDATE sales_discounts SET used_count=used_count+("
            "SELECT COUNT(*) FROM sales_orders o "
            "WHERE o.owner=sales_discounts.owner "
            "AND o.discount_code=sales_discounts.code "
            "AND o.status='pending' AND o.discount_reserved=0)")
        conn.execute(
            "UPDATE sales_orders SET discount_reserved=1 "
            "WHERE status='pending' AND discount_code<>'' "
            "AND discount_reserved=0")
        conn.execute(
            "UPDATE sales_orders SET receipt_submitted_at="
            "COALESCE(NULLIF(updated_at,0),created_at) "
            "WHERE receipt_submitted_at IS NULL AND "
            "(receipt_file_id<>'' OR receipt_text<>'')")
    except Exception:
        conn.rollback()
        raise
    conn.commit()


# --------------------------------------------------------------------------
# settings + secret encryption (key material lives outside the DB)
# --------------------------------------------------------------------------

def get_setting(conn, key, default=""):
    row = conn.execute("SELECT value FROM settings WHERE key=?",
                       (key,)).fetchone()
    return row[0] if row else default


def set_setting(conn, key, value):
    conn.execute(
        "INSERT INTO settings(key,value) VALUES(?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, "" if value is None else str(value)))


def normalize_host_domain(value):
    """A bare lowercase hostname from user/env input, or "".

    Accepts a pasted URL ("https://reseller.example.com/login") and
    strips scheme, port, path and trailing dot. Anything that is not
    a valid DNS hostname (underscores, spaces, @, IP literals) is
    rejected so a hostile Host/setting can never widen routing.
    """
    raw = (value or "").strip().lower()
    raw = re.sub(r"^[a-z][a-z0-9+.-]*://", "", raw)
    raw = raw.split("/")[0].split("?")[0].split("#")[0]
    raw = raw.rsplit("@", 1)[-1].split(":")[0].rstrip(".")
    return raw if valid_domain(raw) else ""


def panel_domain(app):
    """The real configured panel hostname, never the documentation
    placeholder. Empty when central_url is not configured."""
    configured = normalize_host_domain(app.cfg.get("central_url"))
    return "" if configured in ("", CENTRAL_DOMAIN) else configured


def admin_domains(app):
    """Hostnames that serve the admin panel: the configured central
    URL host plus the built-in default (so changing CENTRAL_URL can
    never lock the admin out of the original domain)."""
    domains = {CENTRAL_DOMAIN}
    configured = normalize_host_domain(app.cfg.get("central_url"))
    if configured:
        domains.add(configured)
    return domains


def sibling_domain(app, label):
    """``<label>.<parent>`` beside the configured admin hostname.

    Existing deployments configure only CENTRAL_URL (for example
    ``sub.customer.example``) and create the conventional
    ``reseller.``/``connect.`` subdomains on the same parent domain.
    Deriving those siblings keeps such a deployment working after an
    upgrade instead of silently falling back to the documentation
    placeholder domains and answering every reseller request 404.
    """
    central = normalize_host_domain(app.cfg.get("central_url"))
    if not central:
        return ""
    labels = central.split(".")
    parent = ".".join(labels[1:]) if len(labels) > 2 else central
    domain = label + "." + parent
    return domain if valid_domain(domain) else ""


def connect_domain(app):
    """Neutral node-API hostname: env/config, then the conventional
    ``connect.`` sibling of the admin domain, then the default."""
    for candidate in (app.cfg.get("connect_domain") or "",
                      sibling_domain(app, "connect"),
                      CONNECT_DOMAIN):
        domain = normalize_host_domain(candidate)
        # A stale placeholder must not shadow a real configured
        # deployment's sibling domain.
        if domain == CONNECT_DOMAIN and \
                sibling_domain(app, "connect") not in ("", CONNECT_DOMAIN):
            continue
        if domain and domain not in admin_domains(app):
            return domain
    return CONNECT_DOMAIN


def reseller_domain(app, conn):
    """The reseller sign-in hostname: admin setting, then env/config,
    then the conventional ``reseller.`` sibling of the admin domain,
    then the built-in default. A value colliding with the admin or
    connect host is ignored rather than merging the two panels."""
    sibling = sibling_domain(app, "reseller")
    for candidate in (get_setting(conn, "reseller_domain", ""),
                      app.cfg.get("reseller_domain") or "",
                      sibling,
                      RESELLER_DOMAIN):
        domain = normalize_host_domain(candidate)
        # Settings saved from a fresh-install form can contain the
        # documentation placeholder; on a real deployment that stale
        # value must not shadow the actual reseller subdomain.
        if domain == RESELLER_DOMAIN and sibling not in ("", RESELLER_DOMAIN):
            continue
        if domain and domain != connect_domain(app) and \
                domain not in admin_domains(app):
            return domain
    return sibling or RESELLER_DOMAIN


def reseller_login_url(app, conn):
    return "https://" + reseller_domain(app, conn) + "/reseller/login"


def subscription_url(app, conn, user, token=None, reseller_id=None):
    """Full copyable subscription URL for a node user.

    A reseller's verified custom subscription domain wins; other
    reseller users use the shared reseller domain, and admin users use
    the configured central panel URL.
    """
    if token is None:
        token = ensure_user_sub_token(app, conn, user)
    if reseller_id is None:
        try:
            reseller_id = user["reseller_id"] or ""
        except (KeyError, IndexError, TypeError):
            reseller_id = ""
    if reseller_id:
        reseller = get_reseller(conn, reseller_id)
        if reseller is not None and reseller["sub_domain"] and \
                reseller["sub_domain_status"] == "verified":
            return "https://" + reseller["sub_domain"] + "/sub/" + token
        return "https://" + reseller_domain(app, conn) + "/sub/" + token
    base = (app.cfg.get("central_url") or CENTRAL_URL).rstrip("/")
    return base + "/sub/" + token


def admin_login_url(app):
    return (app.cfg.get("central_url") or CENTRAL_URL).rstrip("/") \
        + "/login"


def get_neon_color(conn):
    return normalize_neon_color(get_setting(conn, "neon_color")) \
        or DEFAULT_NEON


def get_customer_neon_color(conn):
    """Default/sample neon for customer panels, set from the master."""
    return normalize_neon_color(
        get_setting(conn, "customer_neon_color")) or get_neon_color(conn)


def get_int_setting(conn, key, default, minimum, maximum):
    try:
        value = int(get_setting(conn, key, ""))
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, value))


def get_bool_setting(conn, key, default=False):
    raw = get_setting(conn, key, "")
    if raw == "":
        return default
    return raw == "1"


def master_lang(conn, cookie_lang=""):
    if cookie_lang in LANGS:
        return cookie_lang
    stored = get_setting(conn, "master_lang", "")
    return stored if stored in LANGS else "fa"


def session_ttl_seconds(conn):
    return get_int_setting(conn, "session_days", DEFAULT_SESSION_DAYS,
                           1, 3650) * 86400


def lockout_settings(conn):
    return {
        "max_failures": get_int_setting(
            conn, "lockout_max_failures", DEFAULT_LOCKOUT_MAX_FAILURES,
            1, 1000),
        "window_minutes": get_int_setting(
            conn, "lockout_window_minutes",
            DEFAULT_LOCKOUT_WINDOW_MINUTES, 1, 10080),
        "lockout_minutes": get_int_setting(
            conn, "lockout_minutes", DEFAULT_LOCKOUT_MINUTES, 1, 10080),
    }


class SecretError(Exception):
    pass


def _secret_material(app, create=False):
    """Return key bytes for DB-secret encryption, from outside the DB.

    Preference: RMD_BOT_SECRET_KEY env, then a 0600 key file
    (RMD_BOT_SECRET_KEY_FILE or bot-secret.key next to the DB,
    auto-created on first use). Raises SecretError when no material is
    available, so a secret is never silently stored in plaintext.
    """
    env_key = (app.cfg.get("bot_secret_key") or "").strip()
    if env_key:
        return hashlib.sha256(
            ("rambod-panel-secret:" + env_key).encode("utf-8")).digest()
    path = (app.cfg.get("bot_secret_key_file") or "").strip()
    if not path:
        db_dir = os.path.dirname(os.path.abspath(app.cfg["db_path"]))
        path = os.path.join(db_dir, "bot-secret.key")
    try:
        with open(path, "rb") as fh:
            content = fh.read().strip()
        if len(content) >= 32:
            return hashlib.sha256(content).digest()
    except OSError:
        pass
    if not create:
        raise SecretError("secret key file is missing")
    material = secrets.token_bytes(48)
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, base64.b64encode(material))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return hashlib.sha256(base64.b64encode(material)).digest()


def encrypt_secret(app, plaintext):
    """Authenticated encryption with stdlib primitives only.

    HMAC-SHA256 in counter mode as the keystream plus encrypt-then-MAC.
    Format: v1.<b64 nonce>.<b64 ciphertext>.<b64 tag>
    """
    master = _secret_material(app, create=True)
    enc_key = hmac.new(master, b"enc", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"mac", hashlib.sha256).digest()
    nonce = secrets.token_bytes(16)
    data = plaintext.encode("utf-8")
    stream = b""
    counter = 0
    while len(stream) < len(data):
        stream += hmac.new(enc_key, nonce + counter.to_bytes(4, "big"),
                           hashlib.sha256).digest()
        counter += 1
    ciphertext = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    return "v1.%s.%s.%s" % (
        b64url_nopad(nonce), b64url_nopad(ciphertext), b64url_nopad(tag))


def decrypt_secret(app, stored):
    """Return the plaintext, or None when it cannot be recovered."""
    if not stored:
        return None
    try:
        version, nonce_b64, ct_b64, tag_b64 = stored.split(".")
        if version != "v1":
            return None
        nonce = b64_decode_loose(nonce_b64)
        ciphertext = b64_decode_loose(ct_b64)
        tag = b64_decode_loose(tag_b64)
        master = _secret_material(app, create=False)
        enc_key = hmac.new(master, b"enc", hashlib.sha256).digest()
        mac_key = hmac.new(master, b"mac", hashlib.sha256).digest()
        expected = hmac.new(mac_key, nonce + ciphertext,
                            hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            return None
        stream = b""
        counter = 0
        while len(stream) < len(ciphertext):
            stream += hmac.new(enc_key,
                               nonce + counter.to_bytes(4, "big"),
                               hashlib.sha256).digest()
            counter += 1
        return bytes(a ^ b for a, b in zip(ciphertext, stream)) \
            .decode("utf-8")
    except Exception:
        return None


def mask_secret(value, lang="fa"):
    if lang == "en":
        return "•••••••• (set)" if value else "not set"
    return "•••••••• (تنظیم شده)" if value else "تنظیم نشده"


# --------------------------------------------------------------------------
# sales-bot settings (stored in settings; token encrypted, never shown)
# --------------------------------------------------------------------------

def default_bot_plans():
    return [
        {"plan": plan, "enabled": True, "price": 0,
         "duration_months": 1, "duration_days": 0, "max_clients": 0}
        for plan in PLANS
    ]


def validate_bot_plans(raw):
    """Normalise the sellable-plan list; raise ValueError on bad input.

    Gaming-only: legacy social/combined rows migrate to gaming.
    When several legacy rows collapse into the one gaming row, the
    gaming row wins, then combined, then social — the price buyers
    already pay for gaming never silently changes.
    """
    if not isinstance(raw, list):
        raise ValueError("plans must be a list")
    seen = set()
    by_plan = {}
    priority = {"gaming": 0, "combined": 1, "social": 2}
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("plan entry must be an object")
        raw_plan = str(item.get("plan", "")).strip()
        plan = normalize_plan(raw_plan)
        if plan is None or raw_plan in seen:
            raise ValueError("unknown or duplicate plan")
        seen.add(raw_plan)
        price = int(item.get("price", 0))
        months = int(item.get("duration_months", 0))
        days = int(item.get("duration_days", 0))
        max_clients = int(item.get("max_clients", 0))
        if price < 0 or months < 0 or days < 0 or max_clients < 0:
            raise ValueError("negative plan value")
        if price > 10 ** 12 or months > 120 or days > 3650 \
                or max_clients > 1000000:
            raise ValueError("plan value too large")
        if months == 0 and days == 0:
            raise ValueError("plan duration must be positive")
        row = {
            "plan": plan,
            "allowed_plans": normalize_allowed_plans(
                item.get("allowed_plans"), fallback=plan),
            "enabled": bool(item.get("enabled", True)),
            "price": price,
            "duration_months": months,
            "duration_days": days,
            "max_clients": max_clients,
        }
        current = by_plan.get(plan)
        if current is None or priority[raw_plan] < current[0]:
            by_plan[plan] = (priority[raw_plan], row)
    plans = [by_plan[plan][1] for plan in PLANS if plan in by_plan]
    if not plans:
        raise ValueError("at least one plan is required")
    return plans


DEFAULT_CONTACT_USERNAME = "@YourSupport"
BOT_TEXT_KEYS = (
    "welcome_fa", "welcome_en", "rules_fa", "rules_en",
    "support_fa", "support_en", "renewal_message_fa",
    "renewal_message_en", "broadcast_fa", "broadcast_en",
    "reply_fa", "reply_en",
)

# Built-in bot texts: the single source both the panel form (prefill /
# reset / preview) and the bot runtime fall back to. A stored custom
# text equal to the default is saved as "" so defaults stay live.
DEFAULT_RULES_FA = (
    "📜 قوانین استفاده\n\n"
    "۱) این سرویس فقط برای استفادهٔ مجاز و مطابق قوانین کشور محل "
    "استفادهٔ شماست.\n"
    "۲) اشتراک DNS و حساب نمایندگی شخصی است؛ اطلاعات ورود و لینک "
    "اشتراک را با دیگران به اشتراک نگذارید.\n"
    "۳) مدت، حجم، پلن و سقف‌ها همان است که هنگام خرید انتخاب و "
    "تأیید شده است.\n"
    "۴) پرداخت فقط کارت‌به‌کارت است و تحویل بعد از بررسی و تأیید "
    "رسید انجام می‌شود. رسید جعلی یا پرداخت برگشتی باعث توقف "
    "خدمات می‌شود.\n"
    "۵) برای خرید نام یا شماره موبایل گرفته نمی‌شود.\n"
    "۶) پشتیبانی از همین ربات است؛ کد سفارش و توضیح مشکل را "
    "بفرستید.\n\n"
    "با زدن دکمهٔ زیر این قوانین را می‌پذیرید.")
DEFAULT_RULES_EN = (
    "📜 Terms of use\n\n"
    "1) This service is for lawful use only.\n"
    "2) DNS subscriptions and reseller accounts are personal; do not "
    "share login details or subscription links.\n"
    "3) Duration, traffic, plan and caps are exactly what was "
    "selected and approved at purchase.\n"
    "4) Payment is card-to-card only and delivery follows receipt "
    "approval. Fake receipts or chargebacks may stop the service.\n"
    "5) No name or mobile number is asked for a purchase.\n"
    "6) Support is through this bot; include your order code and a "
    "description of the problem.\n\n"
    "Tap the button below to accept these rules.")
BOT_TEXT_DEFAULTS = {
    "welcome_fa": "سلام! به ربات فروش DNS و نمایندگی RMD PANEL خوش آمدید.",
    "welcome_en": "Hello! Welcome to the RMD PANEL DNS and reseller shop.",
    "rules_fa": DEFAULT_RULES_FA,
    "rules_en": DEFAULT_RULES_EN,
    "support_fa": ("پشتیبانی از همین ربات است: دکمهٔ پشتیبانی را بزنید "
                   "و کد سفارش و مشکل را توضیح دهید."),
    "support_en": ("Support is through this bot: tap Support and "
                   "describe the problem with your order code."),
    "renewal_message_fa": ("⏰ اشتراک شما ({plan}) تا {days} روز دیگر "
                           "منقضی می‌شود ({expiry}). برای جلوگیری از "
                           "قطعی از منوی ربات تمدید کنید."),
    "renewal_message_en": ("⏰ Your subscription ({plan}) expires in {days} "
                           "day(s) ({expiry}). Renew from the bot menu "
                           "to avoid interruption."),
    "broadcast_fa": "📣 اطلاعیهٔ مدیریت\n\n{message}",
    "broadcast_en": "📣 Announcement\n\n{message}",
    "reply_fa": "🆘 پاسخ پشتیبانی:\n{message}",
    "reply_en": "🆘 Support reply:\n{message}",
}


def effective_bot_text(key, custom, welcome_text=""):
    """The text the bot actually sends: custom override or default.

    Legacy bot_welcome_text still counts as the FA welcome override.
    """
    custom = (custom or "").strip()
    if custom:
        return custom
    if key == "welcome_fa" and (welcome_text or "").strip():
        return welcome_text.strip()
    return BOT_TEXT_DEFAULTS.get(key, "")


def stored_bot_text(key, submitted):
    """What to persist for a form value: "" when it is the default,
    so saving an untouched prefilled box changes nothing."""
    value = (submitted or "").strip()
    if value == BOT_TEXT_DEFAULTS.get(key, "").strip():
        return ""
    return value[:8000]


def _numeric_chat(value):
    value = str(value or "").strip()
    return value if re.match(r"^-?\d{3,20}$", value) else ""


def manager_chat_id(settings):
    """The one connected Telegram manager chat (numeric), or "".

    Falls back to the legacy manually-entered ids so existing installs
    keep working until the manager reconnects with the code button.
    """
    for key in ("manager_chat_id", "admin_telegram_id",
                "alert_telegram_id", "renewal_telegram_id"):
        chat = _numeric_chat(settings.get(key))
        if chat:
            return chat
    return ""


def destination_chat_id(settings, kind):
    """Effective destination: advanced override, else the manager.

    kind: alert | renewal | backup | orders. An override equal to the
    manager is not an override at all.
    """
    manager = manager_chat_id(settings)
    override_key = {
        "alert": "alert_telegram_id",
        "renewal": "renewal_telegram_id",
        "backup": "backup_chat_id",
        "orders": "admin_telegram_id",
    }[kind]
    override = _numeric_chat(settings.get(override_key))
    if override and override != manager:
        return override
    return manager


def destination_override(settings, kind):
    """The advanced override value to show in the form ("" = manager)."""
    manager = manager_chat_id(settings)
    dest = destination_chat_id(settings, kind)
    return dest if dest and dest != manager else ""


def validate_bot_offers(raw):
    """Normalise custom multi-plan offers (bot_offers_json)."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("offers must be a list")
    offers = []
    seen = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("offer entry must be an object")
        plans = normalize_allowed_plans(
            item.get("plans"), allow_empty=True)
        if not plans:
            raise ValueError("offer needs at least one plan")
        price = int(item.get("price", 0))
        months = int(item.get("duration_months", 0))
        days = int(item.get("duration_days", 0))
        max_clients = int(item.get("max_clients", 0))
        volume = float(item.get("volume_gb", 0) or 0)
        if price < 0 or months < 0 or days < 0 or max_clients < 0 \
                or volume < 0 or volume != volume \
                or volume in (float("inf"), float("-inf")):
            raise ValueError("negative offer value")
        if price > 10 ** 12 or months > 120 or days > 3650 \
                or max_clients > 1000000 or volume > 10 ** 7:
            raise ValueError("offer value too large")
        if months == 0 and days == 0:
            raise ValueError("offer duration must be positive")
        offer_id = str(item.get("id") or "+".join(plans)).strip()[:64]
        if offer_id in seen:
            raise ValueError("duplicate offer id")
        seen.add(offer_id)
        offers.append({
            "id": offer_id,
            "plans": plans,
            "price": price,
            "duration_months": months,
            "duration_days": days,
            "max_clients": max_clients,
            "volume_gb": volume,
            "enabled": bool(item.get("enabled", True)),
            "label_fa": str(item.get("label_fa") or "")[:128],
            "label_en": str(item.get("label_en") or "")[:128],
        })
    return offers


# --- one pricing source: the sale cards (bot_offers_json) ---------------
# The old simple per-plan prices (bot_plans_json) and the custom
# multi-plan offers used to be two editable copies of the same thing.
# Now the cards are the only stored/editable pricing; the per-plan
# rows every older reader expects are derived from the cards, and the
# legacy rows migrate into equivalent cards exactly once (the
# bot_offers_migrated flag; any pricing save persists the cards and
# clears the legacy row, so a deleted card never resurrects).

def offer_card_from_legacy_plan(row):
    """One legacy simple-price row as its equivalent sale card."""
    plan = normalize_plan(row["plan"]) or "gaming"
    price = int(row.get("price") or 0)
    return {
        "id": plan,
        "plans": normalize_allowed_plans(
            row.get("allowed_plans"), fallback=plan),
        "price": price,
        "duration_months": int(row.get("duration_months") or 0),
        "duration_days": int(row.get("duration_days") or 0),
        "max_clients": int(row.get("max_clients") or 0),
        "volume_gb": 0,
        # A zero price was never sellable; keep it unsellable.
        "enabled": bool(row.get("enabled")) and price > 0,
        "label_fa": "", "label_en": "",
    }


def _offer_terms_key(offer):
    return (tuple(offer["plans"]), offer["duration_months"],
            offer["duration_days"], offer["max_clients"],
            float(offer.get("volume_gb") or 0), offer["price"])


def merge_legacy_plans_into_offers(legacy_plans, offers):
    """Cards = existing offers + migrated legacy rows not already in.

    A legacy row is skipped when a card already carries its id (the
    migrated card, possibly edited since) or an identical card
    (same plans/duration/cap/volume/price) already exists.
    """
    merged = [dict(o) for o in offers]
    ids = {o["id"] for o in merged}
    terms = {_offer_terms_key(o) for o in merged}
    for row in legacy_plans or []:
        card = offer_card_from_legacy_plan(row)
        if card["id"] in ids or _offer_terms_key(card) in terms:
            continue
        merged.append(card)
        ids.add(card["id"])
        terms.add(_offer_terms_key(card))
    return merged


def derived_bot_plans(offers):
    """Per-plan view derived from the cards (compat for old readers).

    For each plan the representative card is the one migrated from
    that plan (id == plan), else the cheapest enabled card for
    exactly that plan, else the cheapest enabled card containing it.
    """
    rows = []
    for plan in PLANS:
        exact = [o for o in offers if o["plans"] == [plan]]
        containing = [o for o in offers if plan in o["plans"]]
        enabled_exact = [o for o in exact if o["enabled"]]
        enabled_containing = [o for o in containing if o["enabled"]]
        rep = next((o for o in offers if o["id"] == plan), None) \
            or (min(enabled_exact, key=lambda o: o["price"])
                if enabled_exact else None) \
            or (min(enabled_containing, key=lambda o: o["price"])
                if enabled_containing else None) \
            or (exact[0] if exact else None)
        if rep is None:
            rows.append({"plan": plan, "allowed_plans": [plan],
                         "enabled": False, "price": 0,
                         "duration_months": 1, "duration_days": 0,
                         "max_clients": 0})
        else:
            rows.append({
                "plan": plan, "allowed_plans": list(rep["plans"]),
                "enabled": bool(enabled_containing),
                "price": rep["price"],
                "duration_months": rep["duration_months"],
                "duration_days": rep["duration_days"],
                "max_clients": rep["max_clients"]})
    return rows


def save_bot_offers(conn, offers):
    """Persist the single pricing source; caller commits."""
    validated = validate_bot_offers(offers)
    set_setting(conn, "bot_offers_json",
                json.dumps(validated, ensure_ascii=False))
    set_setting(conn, "bot_offers_migrated", "1")
    set_setting(conn, "bot_plans_json", "")
    return validated


def load_bot_offers(conn):
    """The sale cards, with one-time legacy migration applied.

    Read-only: migration is in-memory until the next pricing save
    (panel form, bot /setprice, catalog update) persists it via
    save_bot_offers, which also clears the legacy row.
    """
    offers_raw = get_setting(conn, "bot_offers_json", "")
    try:
        offers = validate_bot_offers(
            json.loads(offers_raw)) if offers_raw else []
    except Exception:
        offers = []
    if get_setting(conn, "bot_offers_migrated", "") != "1":
        plans_raw = get_setting(conn, "bot_plans_json", "")
        try:
            legacy = validate_bot_plans(json.loads(plans_raw)) \
                if plans_raw else default_bot_plans()
        except Exception:
            legacy = default_bot_plans()
        offers = merge_legacy_plans_into_offers(legacy, offers)
    return offers


def normalize_contact_username(value):
    value = (value or "").strip()
    if not value:
        return DEFAULT_CONTACT_USERNAME
    if not value.startswith("@"):
        value = "@" + value
    if not re.match(r"^@[A-Za-z0-9_]{5,32}$", value):
        return DEFAULT_CONTACT_USERNAME
    return value


def load_bot_settings(app, conn, include_token=False):
    # One pricing source: the sale cards. "plans" is derived from
    # them for older readers; it is never stored or edited separately.
    offers = load_bot_offers(conn)
    plans = derived_bot_plans(offers)
    # Historical bot_payment_mode/bot_payment_provider rows are ignored:
    # card-to-card is the only method and cannot be switched.
    payment_mode = "card_to_card"
    token_enc = get_setting(conn, "bot_token_enc", "")
    settings = {
        "enabled": get_setting(conn, "bot_enabled", "0") == "1",
        "token_set": bool(token_enc),
        "admin_telegram_id": get_setting(conn, "bot_admin_telegram_id", ""),
        "manager_chat_id": get_setting(conn, "bot_manager_chat_id", ""),
        "manager_username": get_setting(conn, "bot_manager_username", ""),
        "welcome_text": get_setting(
            conn, "bot_welcome_text", BOT_TEXT_DEFAULTS["welcome_fa"]),
        "plans": plans,
        "payment_mode": payment_mode,
        "last_status": get_setting(conn, "bot_last_status", ""),
        "last_error": get_setting(conn, "bot_last_error", ""),
        "last_checked_at": get_setting(conn, "bot_last_checked_at", ""),
        "last_seen_at": get_setting(conn, "bot_last_seen_at", ""),
        "username": get_setting(conn, "bot_username", ""),
        "webhook_status": get_setting(conn, "bot_webhook_status", ""),
        "webhook_url": get_setting(conn, "bot_webhook_url", ""),
        "webhook_error": get_setting(conn, "bot_webhook_error", ""),
        "webhook_checked_at": get_setting(
            conn, "bot_webhook_checked_at", ""),
        "webhook_pending_updates": get_setting(
            conn, "bot_webhook_pending_updates", ""),
        "notify_admin": get_bool_setting(conn, "bot_notify_admin", True),
        # Display contact for alerts/renewals. A username alone cannot
        # receive bot DMs: the numeric chat_id is captured when that
        # account starts the bot / uses the connect code (see
        # verify_admin_connect_code), and only numeric ids are used
        # as notification recipients.
        "contact_username": normalize_contact_username(
            get_setting(conn, "bot_contact_username", "")),
        "renewal_contact_username": normalize_contact_username(
            get_setting(conn, "bot_renewal_contact_username", "")
            or get_setting(conn, "bot_contact_username", "")),
        "alert_telegram_id": get_setting(
            conn, "bot_alert_telegram_id", ""),
        "renewal_telegram_id": get_setting(
            conn, "bot_renewal_telegram_id", ""),
        "reminder_admin_copy": get_bool_setting(
            conn, "bot_reminder_admin_copy", True),
        "backup_chat_id": get_setting(conn, "bot_backup_chat_id", ""),
        "texts": {key: get_setting(conn, "bot_" + key, "")
                  for key in BOT_TEXT_KEYS},
        "text_defaults": dict(BOT_TEXT_DEFAULTS),
        "payment": {
            # Canonical bot keys, mirrored to payment_card_* rows.
            "card_number": get_setting(conn, "bot_card_number", "")
            or get_setting(conn, "payment_card_number", ""),
            "card_holder": get_setting(conn, "bot_card_holder", "")
            or get_setting(conn, "payment_card_holder", ""),
        },
        # Trial offers for the bot: price per length; the client cap is
        # always TRIAL_MAX_CLIENTS and each identity may trial once.
        "trial": {
            "enabled": get_bool_setting(conn, "bot_trial_enabled", True),
            "price_1_day": get_int_setting(
                conn, "bot_trial_price_1", 0, 0, 10 ** 12),
            "price_3_days": get_int_setting(
                conn, "bot_trial_price_3", 0, 0, 10 ** 12),
            "max_clients": TRIAL_MAX_CLIENTS,
            "allowed_plans": normalize_allowed_plans(
                get_setting(conn, "bot_trial_allowed_plans", ""),
                fallback="gaming"),
        },
    }
    settings["effective_texts"] = {
        key: effective_bot_text(key, settings["texts"].get(key),
                                settings["welcome_text"])
        for key in BOT_TEXT_KEYS}
    settings["manager_chat_id"] = manager_chat_id(settings)
    settings["destinations"] = {
        kind: destination_chat_id(settings, kind)
        for kind in ("alert", "renewal", "backup", "orders")}
    settings["destination_overrides"] = {
        kind: destination_override(settings, kind)
        for kind in ("alert", "renewal", "backup", "orders")}
    settings["offers"] = offers
    if include_token:
        settings["token"] = decrypt_secret(app, token_enc) or ""
    return settings


def load_backup_settings(app, conn, include_token=False):
    """Separate backup-bot settings; token encrypted + masked."""
    token_enc = get_setting(conn, "backup_bot_token_enc", "")
    schedule = get_setting(conn, "backup_schedule", "manual")
    if schedule not in ("manual", "daily", "weekly"):
        schedule = "manual"
    settings = {
        "enabled": get_bool_setting(conn, "backup_enabled", False),
        "token_set": bool(token_enc),
        "recipient_id": get_setting(conn, "backup_recipient_id", "")
        or get_setting(conn, "bot_backup_chat_id", ""),
        "recipient_override": get_setting(conn, "backup_recipient_id", "")
        or get_setting(conn, "bot_backup_chat_id", ""),
        "schedule": schedule,
        "last_sent_at": get_setting(conn, "backup_last_sent_at", ""),
        "last_status": get_setting(conn, "backup_last_status", ""),
        "last_error": get_setting(conn, "backup_last_error", ""),
    }
    manager = manager_chat_id({
        "manager_chat_id": get_setting(conn, "bot_manager_chat_id", ""),
        "admin_telegram_id": get_setting(
            conn, "bot_admin_telegram_id", ""),
        "alert_telegram_id": get_setting(
            conn, "bot_alert_telegram_id", "")})
    if not _numeric_chat(settings["recipient_id"]):
        settings["recipient_id"] = manager
        settings["recipient_override"] = ""
    elif settings["recipient_id"] == manager:
        settings["recipient_override"] = ""
    if include_token:
        settings["token"] = decrypt_secret(app, token_enc) or ""
    return settings


def get_bot_catalog(app, conn):
    """The synced price/plan catalog the sales bot sells from.

    The master panel is the single source: prices, durations, caps,
    allowed plans and trial offers all come from here.
    """
    settings = load_bot_settings(app, conn)
    return {
        "plans": settings["plans"],
        "offers": settings["offers"],
        "trial": settings["trial"],
        "payment": settings["payment"],
        "welcome_text": settings["welcome_text"],
        "texts": settings["effective_texts"],
        "contact_username": settings["contact_username"],
        "renewal_contact_username":
            settings["renewal_contact_username"],
        "enabled": settings["enabled"],
    }


def update_bot_catalog(app, conn, plans=None, trial=None,
                       payment_card_number=None,
                       payment_card_holder=None, offers=None,
                       texts=None):
    """Save bot prices/plans from either side (master panel or bot).

    Both write the same settings rows, so the catalog stays in sync
    whichever side edited it. Caller commits. Returns the catalog.
    """
    if plans is not None:
        # Legacy callers: simple per-plan prices become cards merged
        # into the one pricing source (same id replaces that card).
        current = load_bot_offers(conn)
        for row in validate_bot_plans(plans):
            card = offer_card_from_legacy_plan(row)
            current = [o for o in current if o["id"] != card["id"]]
            current.append(card)
        save_bot_offers(conn, current)
    if trial is not None:
        if "enabled" in trial:
            set_setting(conn, "bot_trial_enabled",
                        "1" if trial["enabled"] else "0")
        if "price_1_day" in trial:
            set_setting(conn, "bot_trial_price_1",
                        max(0, int(trial["price_1_day"])))
        if "price_3_days" in trial:
            set_setting(conn, "bot_trial_price_3",
                        max(0, int(trial["price_3_days"])))
        if "allowed_plans" in trial:
            set_setting(conn, "bot_trial_allowed_plans", json.dumps(
                normalize_allowed_plans(trial["allowed_plans"],
                                        fallback="gaming")))
    if payment_card_number is not None:
        card = re.sub(r"\D", "", str(payment_card_number))[:32]
        set_setting(conn, "bot_card_number", card)
        set_setting(conn, "payment_card_number", card)
    if payment_card_holder is not None:
        holder = str(payment_card_holder).strip()[:128]
        set_setting(conn, "bot_card_holder", holder)
        set_setting(conn, "payment_card_holder", holder)
    if offers is not None:
        save_bot_offers(conn, offers)
    if texts is not None:
        for key in BOT_TEXT_KEYS:
            if key in texts:
                set_setting(conn, "bot_" + key,
                            stored_bot_text(key, texts[key]))
    return get_bot_catalog(app, conn)


def register_admin_chat(conn, chat_id, username=""):
    """Store the numeric chat_id captured from /start or /connectadmin.

    Only numeric ids can receive bot DMs; @YourSupportUsername is the
    display contact until its numeric chat_id is registered here.
    """
    chat_id = str(chat_id or "").strip()
    if not re.match(r"^-?\d{3,20}$", chat_id):
        return False
    # One manager identity: order approval, alerts, renewal copies and
    # backup all default to this chat. Legacy alert/renewal rows that
    # merely mirrored the old manager are cleared so they do not turn
    # into stale overrides; a deliberately different override stays.
    previous = _numeric_chat(get_setting(conn, "bot_manager_chat_id", "")) \
        or _numeric_chat(get_setting(conn, "bot_admin_telegram_id", ""))
    set_setting(conn, "bot_manager_chat_id", chat_id)
    set_setting(conn, "bot_admin_telegram_id", chat_id)
    for key in ("bot_alert_telegram_id", "bot_renewal_telegram_id"):
        if _numeric_chat(get_setting(conn, key, "")) in (previous, chat_id):
            set_setting(conn, key, "")
    if username:
        set_setting(conn, "bot_manager_username",
                    normalize_contact_username(username))
        set_setting(conn, "bot_contact_username",
                    normalize_contact_username(username))
        set_setting(conn, "bot_renewal_contact_username",
                    normalize_contact_username(username))
    return True


def make_admin_connect_code(app, conn, ttl_seconds=3600):
    """One-time code the operator sends to the bot as /connectadmin CODE
    from the @YourSupportUsername account. Only its hash is stored."""
    code = secrets.token_urlsafe(9)
    set_setting(conn, "bot_connect_code_hash",
                hashlib.sha256(code.encode()).hexdigest())
    set_setting(conn, "bot_connect_code_expires_at",
                app.now() + int(ttl_seconds))
    return code


def verify_admin_connect_code(app, conn, code, chat_id, username=""):
    """Bot-side contract for /connectadmin: verify + register chat_id.

    When a username is supplied it must match the configured contact
    (@YourSupportUsername by default). Caller commits.
    """
    stored = get_setting(conn, "bot_connect_code_hash", "")
    expires = get_setting(conn, "bot_connect_code_expires_at", "")
    if not stored or not expires.isdigit() \
            or app.now() > int(expires):
        return False
    if not hmac.compare_digest(
            hashlib.sha256((code or "").strip().encode()).hexdigest(),
            stored):
        return False
    expected = normalize_contact_username(
        get_setting(conn, "bot_contact_username", "")).lower()
    if username and normalize_contact_username(username).lower() \
            != expected:
        return False
    if not register_admin_chat(conn, chat_id, username):
        return False
    set_setting(conn, "bot_connect_code_hash", "")
    set_setting(conn, "bot_connect_code_expires_at", "")
    return True


def record_bot_status(conn, status, error="", username=None, now=None,
                      seen=False):
    set_setting(conn, "bot_last_status", status)
    # Errors must never carry the token; callers sanitise, and we also
    # strip anything token-shaped here as a second line of defence.
    error = re.sub(r"\d{5,}:[A-Za-z0-9_\-]{20,}", "***", error or "")
    set_setting(conn, "bot_last_error", error[:300])
    if now is not None:
        set_setting(conn, "bot_last_checked_at", now)
        if seen:
            set_setting(conn, "bot_last_seen_at", now)
    if username is not None:
        set_setting(conn, "bot_username", username)


# --------------------------------------------------------------------------
# Telegram Bot API (stdlib urllib; token never logged or echoed)
# --------------------------------------------------------------------------

def telegram_api_call(token, method, payload=None, timeout=15,
                      transport=None):
    """Call the Bot API. Returns the `result`; raises RuntimeError with a
    token-free message on failure. `transport` is injectable for tests:
    transport(url, payload_dict, timeout) -> parsed JSON dict.
    """
    if not token:
        raise RuntimeError("bot token is not configured")
    url = "https://api.telegram.org/bot%s/%s" % (token, method)
    try:
        if transport is not None:
            data = transport(url, payload or {}, timeout)
        else:
            request = urllib.request.Request(
                url,
                data=json.dumps(payload or {}).encode("utf-8"),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
    except RuntimeError:
        raise
    except Exception as exc:
        message = str(exc).replace(token, "***")
        raise RuntimeError("telegram %s failed: %s" % (method, message))
    if not isinstance(data, dict) or not data.get("ok"):
        description = ""
        if isinstance(data, dict):
            description = str(data.get("description", ""))
        raise RuntimeError("telegram %s failed: %s"
                           % (method, description.replace(token, "***")))
    return data.get("result")


def send_telegram_text(token, chat_id, text, reply_markup=None,
                       transport=None, parse_mode=None):
    payload = {"chat_id": chat_id, "text": text}
    if parse_mode:
        payload["parse_mode"] = parse_mode
    if reply_markup is not None:
        payload["reply_markup"] = reply_markup
    return telegram_api_call(token, "sendMessage", payload,
                             transport=transport)


def telegram_send_document(token, chat_id, filename, content, caption="",
                           transport=None, timeout=30):
    """sendDocument with an in-memory file. Token never logged/echoed.

    `transport(url, payload, timeout)` is injectable for tests; the
    payload then carries the raw bytes under "document".
    """
    if not token:
        raise RuntimeError("bot token is not configured")
    url = "https://api.telegram.org/bot%s/sendDocument" % token
    try:
        if transport is not None:
            data = transport(url, {
                "chat_id": chat_id, "filename": filename,
                "document": content, "caption": caption}, timeout)
        else:
            boundary = "----rmd" + secrets.token_hex(12)
            body = b""
            for name, value in (("chat_id", str(chat_id)),
                                ("caption", caption)):
                body += ("--%s\r\nContent-Disposition: form-data; "
                         "name=\"%s\"\r\n\r\n%s\r\n"
                         % (boundary, name, value)).encode("utf-8")
            body += ("--%s\r\nContent-Disposition: form-data; "
                     "name=\"document\"; filename=\"%s\"\r\n"
                     "Content-Type: application/octet-stream\r\n\r\n"
                     % (boundary, filename)).encode("utf-8")
            body += content + ("\r\n--%s--\r\n" % boundary).encode()
            request = urllib.request.Request(
                url, data=body, headers={
                    "Content-Type": "multipart/form-data; boundary=%s"
                    % boundary})
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
    except RuntimeError:
        raise
    except Exception as exc:
        raise RuntimeError("telegram sendDocument failed: %s"
                           % str(exc).replace(token, "***"))
    if not isinstance(data, dict) or not data.get("ok"):
        description = str(data.get("description", "")) \
            if isinstance(data, dict) else ""
        raise RuntimeError("telegram sendDocument failed: %s"
                           % description.replace(token, "***"))
    return data.get("result")


def bot_webhook_url(app):
    return (app.cfg.get("central_url") or CENTRAL_URL).rstrip("/") \
        + "/telegram/webhook"


def _sanitize_bot_error(error, *tokens):
    text = str(error or "")
    for token in tokens:
        if token:
            text = text.replace(token, "***")
    return re.sub(r"\d{5,}:[A-Za-z0-9_\-]{20,}", "***", text)[:300]


def sync_bot_webhook(app, conn, transport=None, previous_token=""):
    """Validate the saved bot and (re)register its Telegram webhook.

    This is the only sales-bot runtime setup: saving/enabling the bot,
    pressing Test connection, or opening the panel after an upgrade is
    enough. No cron job or polling process is involved. Caller commits.
    The webhook secret itself is never stored; only its SHA-256 hash is.
    """
    settings = load_bot_settings(app, conn, include_token=True)
    token = settings.get("token") or ""
    previous_token = previous_token or ""
    transport = transport if transport is not None \
        else app.telegram_transport()
    now = app.now()
    set_setting(conn, "bot_webhook_last_attempt_at", now)

    # A replaced/cleared token must not keep receiving updates.
    if previous_token and previous_token != token:
        try:
            telegram_api_call(previous_token, "deleteWebhook",
                              {"drop_pending_updates": False},
                              timeout=8, transport=transport)
        except RuntimeError:
            pass

    if not settings["enabled"] or not token:
        target = token or previous_token
        if target:
            try:
                telegram_api_call(target, "deleteWebhook",
                                  {"drop_pending_updates": False},
                                  timeout=8, transport=transport)
            except RuntimeError:
                pass
        status = "disabled" if not settings["enabled"] else "error"
        error = "" if not settings["enabled"] else \
            "Bot is enabled but its token is missing or unreadable."
        set_setting(conn, "bot_webhook_status", status)
        set_setting(conn, "bot_webhook_url", "")
        set_setting(conn, "bot_webhook_error", error)
        set_setting(conn, "bot_webhook_checked_at", now)
        set_setting(conn, "bot_webhook_secret_hash", "")
        set_setting(conn, "bot_webhook_secret_hash_prev", "")
        record_bot_status(conn, status, error, now=now)
        return {"ok": not settings["enabled"], "status": status,
                "username": settings.get("username", ""),
                "url": "", "error": error}

    url = bot_webhook_url(app)
    if not url.startswith("https://"):
        error = "Webhook needs an HTTPS central URL."
        set_setting(conn, "bot_webhook_status", "error")
        set_setting(conn, "bot_webhook_error", error)
        set_setting(conn, "bot_webhook_checked_at", now)
        record_bot_status(conn, "error", error, now=now)
        return {"ok": False, "status": "error", "username": "",
                "url": url, "error": error}
    try:
        me = telegram_api_call(token, "getMe", {}, timeout=8,
                               transport=transport)
        username = me.get("username", "") if isinstance(me, dict) else ""
        secret = secrets.token_urlsafe(32)
        previous_hash = get_setting(
            conn, "bot_webhook_secret_hash", "")
        telegram_api_call(token, "setWebhook", {
            "url": url,
            "secret_token": secret,
            "allowed_updates": ["message", "callback_query"],
            "drop_pending_updates": False,
            "max_connections": 10,
        }, timeout=10, transport=transport)
        # Persist the new secret hash at once (before verifying), and
        # keep the previous hash acceptable for in-flight updates
        # Telegram already queued with the old secret.
        set_setting(conn, "bot_webhook_secret_hash_prev", previous_hash)
        set_setting(conn, "bot_webhook_secret_hash",
                    hashlib.sha256(secret.encode()).hexdigest())
        info = telegram_api_call(token, "getWebhookInfo", {}, timeout=8,
                                 transport=transport)
        if not isinstance(info, dict) or info.get("url") != url:
            raise RuntimeError(
                "Telegram webhook URL could not be verified.")
        pending = info.get("pending_update_count", 0)
        last_error = _sanitize_bot_error(
            info.get("last_error_message", ""), token, previous_token)
        set_setting(conn, "bot_webhook_status", "connected")
        set_setting(conn, "bot_webhook_url", url)
        set_setting(conn, "bot_webhook_error", last_error)
        set_setting(conn, "bot_webhook_checked_at", now)
        set_setting(conn, "bot_webhook_pending_updates", pending)
        record_bot_status(conn, "ok", last_error, username=username,
                          now=now, seen=True)
        return {"ok": True, "status": "connected",
                "username": username, "url": url, "error": last_error,
                "pending_updates": pending}
    except RuntimeError as exc:
        error = _sanitize_bot_error(exc, token, previous_token)
        set_setting(conn, "bot_webhook_status", "error")
        set_setting(conn, "bot_webhook_url", url)
        set_setting(conn, "bot_webhook_error", error)
        set_setting(conn, "bot_webhook_checked_at", now)
        record_bot_status(conn, "error", error, now=now)
        return {"ok": False, "status": "error", "username": "",
                "url": url, "error": error}


def maybe_sync_bot_webhook(app, conn, force=False):
    """Repair/register an existing saved bot without user setup.

    Throttled so ordinary panel loads do not call Telegram repeatedly.
    A healthy webhook is rechecked at most every six hours; a missing
    or broken one is retried at most every five minutes.
    """
    settings = load_bot_settings(app, conn, include_token=True)
    if not settings["enabled"] or not settings.get("token"):
        return None
    now = app.now()
    checked = settings.get("webhook_checked_at", "")
    if not force and settings.get("webhook_status") == "connected" \
            and checked.isdigit() and now - int(checked) < 6 * 3600:
        return None
    attempt = get_setting(conn, "bot_webhook_last_attempt_at", "")
    if not force and attempt.isdigit() and now - int(attempt) < 300:
        return None
    result = sync_bot_webhook(app, conn)
    conn.commit()
    return result


# --------------------------------------------------------------------------
# application object + shared panel operations
# --------------------------------------------------------------------------

class PanelApp:
    def __init__(self, cfg):
        self.cfg = cfg
        db_dir = os.path.dirname(os.path.abspath(cfg["db_path"]))
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        conn = self.db()
        try:
            migrate_db(conn)
        finally:
            conn.close()

    def now(self):
        return int(self.cfg["now_fn"]())

    def db(self):
        conn = sqlite3.connect(self.cfg["db_path"], timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def admin_password_hash(self, conn):
        if self.cfg.get("admin_password_hash"):
            return self.cfg["admin_password_hash"]
        return get_setting(conn, "admin_password_hash", "")

    def admin_username(self, conn):
        if self.cfg.get("admin_username"):
            return self.cfg["admin_username"]
        return get_setting(conn, "admin_username", "") or "admin"

    def telegram_transport(self):
        return self.cfg.get("telegram_transport")

    def gateway_http(self):
        return self.cfg.get("gateway_http")

    def record_attempt(self, conn, kind, ip, success, subject=""):
        conn.execute(
            "INSERT INTO attempts(kind,ip,ts,success,subject) "
            "VALUES(?,?,?,?,?)",
            (kind, ip, self.now(), 1 if success else 0, subject or ""))
        conn.execute("DELETE FROM attempts WHERE ts < ?",
                     (self.now() - 7 * 86400,))

    def recent_failures(self, conn, kind, ip, window, subject=None):
        if subject is None:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM attempts WHERE kind=? AND ip=? "
                "AND success=0 AND ts>=?",
                (kind, ip, self.now() - window)).fetchone()
        else:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM attempts WHERE kind=? "
                "AND subject=? AND success=0 AND ts>=?",
                (kind, subject, self.now() - window)).fetchone()
        return row["c"]

    def lockout_retry_after(self, conn, subjects):
        """Seconds until the lockout lifts, or 0 when not locked.

        `subjects` is a list of (kind, ip, subject) scopes (key, IP,
        installation). A scope locks when its failures inside the
        window reach the configured maximum; it unlocks
        lockout_minutes after the most recent failure.
        """
        cfg = lockout_settings(conn)
        window = cfg["window_minutes"] * 60
        retry = 0
        for kind, ip, subject in subjects:
            # The newest max_failures failures decide: they lock
            # when they span at most the counting window, and the
            # lock then lasts lockout_minutes after the newest
            # one -- even when that outlasts the window itself
            # (counting only failures inside the window would
            # silently shorten a longer configured lock).
            if subject:
                rows = conn.execute(
                    "SELECT ts FROM attempts WHERE kind=? AND "
                    "subject=? AND success=0 ORDER BY ts DESC "
                    "LIMIT ?", (kind, subject,
                                cfg["max_failures"])).fetchall()
            else:
                rows = conn.execute(
                    "SELECT ts FROM attempts WHERE kind=? AND "
                    "ip=? AND success=0 ORDER BY ts DESC LIMIT ?",
                    (kind, ip, cfg["max_failures"])).fetchall()
            if len(rows) >= cfg["max_failures"]:
                newest = int(rows[0]["ts"])
                oldest = int(rows[-1]["ts"])
                if newest - oldest <= window:
                    unlock_at = newest + cfg["lockout_minutes"] * 60
                    retry = max(retry, unlock_at - self.now())
        return max(0, retry)

    def clear_attempts(self, conn, subjects):
        for kind, ip, subject in subjects:
            if subject:
                conn.execute(
                    "DELETE FROM attempts WHERE kind=? AND subject=? "
                    "AND success=0", (kind, subject))
            else:
                conn.execute(
                    "DELETE FROM attempts WHERE kind=? AND ip=? "
                    "AND success=0", (kind, ip))




















# Buyer-facing delivery: never names or addresses the central/master
# panel. The only public address a buyer ever sees is the generic
# installer download, and only inside the install guide.
INSTALL_COMMAND = ("curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/"
                   "install-rmd-panel.sh | sudo bash")























# --------------------------------------------------------------------------
# admin notifications, expiry reminders, heartbeat alerts
# (master panel + Telegram to Rambod; never end-user data, never tokens)
# --------------------------------------------------------------------------



def notify_admin(app, conn, event, text, subject_id="",
                 throttle_seconds=0, transport=None):
    """Queue + try to send an admin notification. Caller commits.

    Sent to Rambod's Telegram via the sales-bot settings when a token
    and admin id are configured and notifications are enabled; the row
    is always kept for the dashboard. Returns the notification id.
    """
    now = app.now()
    if throttle_seconds and subject_id:
        row = conn.execute(
            "SELECT id FROM admin_notifications WHERE event=? "
            "AND subject_id=? AND created_at>=? ORDER BY id DESC LIMIT 1",
            (event, subject_id, now - throttle_seconds)).fetchone()
        if row:
            return row["id"]
    cursor = conn.execute(
        "INSERT INTO admin_notifications(event,subject_id,text,status,"
        "created_at) VALUES(?,?,?,'queued',?)",
        (event, subject_id or "", text[:2000], now))
    notification_id = cursor.lastrowid
    settings = load_bot_settings(app, conn, include_token=True)
    if not settings["notify_admin"]:
        conn.execute(
            "UPDATE admin_notifications SET status='disabled' WHERE id=?",
            (notification_id,))
        return notification_id
    recipient = destination_chat_id(
        settings, "renewal" if event == "expiry_reminder" else "alert")
    if not re.match(r"^-?\d{3,20}$", str(recipient or "")):
        recipient = ""  # a username alone cannot receive bot DMs
    if not settings["token"] or not recipient:
        conn.execute(
            "UPDATE admin_notifications SET status='no_bot' WHERE id=?",
            (notification_id,))
        return notification_id
    try:
        send_telegram_text(
            settings["token"], recipient, text,
            transport=transport if transport is not None
            else app.telegram_transport())
    except RuntimeError as exc:
        conn.execute(
            "UPDATE admin_notifications SET status='failed',error=? "
            "WHERE id=?", (str(exc)[:300], notification_id))
        record_bot_status(conn, "error", str(exc), now=now)
        return notification_id
    conn.execute(
        "UPDATE admin_notifications SET status='sent',sent_at=? WHERE id=?",
        (now, notification_id))
    return notification_id


def retry_admin_notifications(app, conn, transport=None, limit=20):
    """Retry queued/failed notifications (e.g. bot configured later)."""
    rows = conn.execute(
        "SELECT * FROM admin_notifications WHERE status IN "
        "('queued','failed','no_bot') ORDER BY id LIMIT ?",
        (limit,)).fetchall()
    settings = load_bot_settings(app, conn, include_token=True)
    sent = 0
    if not settings["token"] or not settings["notify_admin"]:
        return 0
    for row in rows:
        recipient = destination_chat_id(
            settings,
            "renewal" if row["event"] == "expiry_reminder" else "alert")
        if not re.match(r"^-?\d{3,20}$", str(recipient or "")):
            continue
        try:
            send_telegram_text(
                settings["token"], recipient,
                row["text"],
                transport=transport if transport is not None
                else app.telegram_transport())
        except RuntimeError as exc:
            conn.execute(
                "UPDATE admin_notifications SET status='failed',error=? "
                "WHERE id=?", (str(exc)[:300], row["id"]))
            continue
        conn.execute(
            "UPDATE admin_notifications SET status='sent',sent_at=?,"
            "error='' WHERE id=?", (app.now(), row["id"]))
        sent += 1
    return sent






def process_node_monitoring(app, conn, transport=None):
    """Offline/recovery/high-usage alerts with per-node state.

    State is stored in settings so a condition alerts once, recovery
    alerts once, and periodic checks do not spam Telegram.
    """
    now = app.now()
    lost_after = get_int_setting(
        conn, "heartbeat_lost_minutes",
        DEFAULT_HEARTBEAT_LOST_MINUTES, 1, 10080) * 60
    usage_limit_gb = get_int_setting(
        conn, "node_usage_alert_gb", 500, 1, 1000000)
    alerts = 0
    for gw in conn.execute(
            "SELECT * FROM gateways WHERE approval_status='approved' "
            "AND enabled=1").fetchall():
        key = "monitor_state_%s" % gw["id"]
        state = get_setting(conn, key, "")
        last = int(gw["last_heartbeat_at"] or 0)
        offline = bool(last and now - last > lost_after)
        high_usage = int(gw["usage_bytes"] or 0) >= usage_limit_gb * 1024 ** 3
        wanted = "offline" if offline else (
            "high_usage" if high_usage else "online")
        if state == wanted:
            continue
        name = gw["name"] or ("Node %d" % gw["id"])
        if wanted == "offline":
            text = "🚨 نود «%s» قطع شد.\nآخرین اتصال: %s" % (
                name, fmt_ts(last))
        elif wanted == "high_usage":
            text = "⚠️ مصرف نود «%s» از %d گیگابایت گذشت.\nمصرف فعلی: %s" % (
                name, usage_limit_gb, human_bytes(gw["usage_bytes"]))
        elif state in ("offline", "high_usage"):
            text = "✅ نود «%s» دوباره سالم و آنلاین است." % name
        else:
            set_setting(conn, key, wanted)
            continue
        notify_admin(app, conn, "node_" + wanted, text,
                     subject_id=str(gw["id"]), transport=transport)
        set_setting(conn, key, wanted)
        alerts += 1
    return alerts


# --------------------------------------------------------------------------
# exports + central backup (no tokens, no key hashes)
# --------------------------------------------------------------------------

SAFE_SETTING_KEYS = [
    "neon_color", "customer_neon_color", "master_lang",
    "admin_username", "session_days", "lockout_max_failures",
    "lockout_window_minutes", "lockout_minutes",
    "heartbeat_lost_minutes", "node_usage_alert_gb", "reseller_domain",
    "bot_enabled", "bot_admin_telegram_id",
    "bot_welcome_text", "bot_plans_json",
    "bot_notify_admin", "bot_trial_enabled", "bot_trial_price_1",
    "bot_trial_price_3", "bot_trial_allowed_plans",
    "backup_enabled", "backup_recipient_id", "backup_schedule",
    "bot_alert_telegram_id", "bot_renewal_telegram_id",
    "bot_contact_username", "bot_renewal_contact_username",
    "bot_card_number", "bot_card_holder",
    "bot_offers_json", "bot_offers_migrated",
    "bot_reminder_admin_copy", "bot_backup_chat_id",
    "bot_rules_fa", "bot_rules_en", "bot_welcome_fa", "bot_welcome_en",
    "bot_support_fa", "bot_support_en",
    "bot_renewal_message_fa", "bot_renewal_message_en",
    "bot_broadcast_fa", "bot_broadcast_en",
    "bot_reply_fa", "bot_reply_en",
    "bot_manager_chat_id", "bot_manager_username",
    "payment_card_number", "payment_card_holder",
    "update_version", "update_url", "update_sha256",
    "auto_update_enabled",
    "dns_sales_enabled", "dns_sales_card_number",
    "dns_sales_card_holder", "dns_sales_support",
    "dns_sales_welcome", "dns_sales_rules", "dns_sales_faq",
    "dns_sales_trial_days", "dns_sales_trial_plan",
    "dns_sales_default_node_id", "dns_sales_sell_mode",
    "dns_sales_pause_dns", "dns_sales_pause_panel",
    "dns_sales_panel_trial_days",
    "dns_sales_panel_trial_max_users",
    "dns_sales_panel_sales_cap",
    "dns_sales_panel_invite_required",
    "dns_sales_panel_price_per_user_month",
    "dns_sales_panel_discount_3m", "dns_sales_panel_discount_6m",
    "dns_sales_panel_discount_12m",
    "dns_sales_panel_qty_threshold",
    "dns_sales_panel_qty_discount",
    "dns_sales_payg_display_dns_price",
    "dns_sales_payg_fixed_hourly", "dns_sales_payg_user_hourly",
    "dns_sales_payg_min_charge", "dns_sales_panel_min_balance",
    "dns_sales_panel_default_node_mode", "dns_sales_referral_percent",
    "dns_sales_banner", "active_sub_theme_id",
    "plan_rules_json",
    "session_idle_minutes", "master_slogan", "master_logo_data",
    "sub_portal_enabled", "sub_portal_title",
    "custom_blocked_domains", "custom_direct_domains",
    "access_allow_all", "rate_limit_qps", "node_upstreams",
]


def _export_rows(app, conn, kind):
    if kind == "sales_orders":
        fields = ("id", "owner", "kind", "offer_title",
                  "telegram_user_id", "telegram_username", "price",
                  "payment_method", "wallet_amount",
                  "external_amount",
                  "status", "reject_reason", "receipt_resubmits",
                  "provisioned_user_id", "provisioned_reseller_id",
                  "decided_by", "decided_at", "delivered_at",
                  "created_at", "updated_at")
        return [{f: o[f] for f in fields} for o in conn.execute(
            "SELECT * FROM sales_orders ORDER BY created_at"
        ).fetchall()]
    raise ValueError("unknown export kind")


# Tables carried by the central backup.
# Secret columns (hashes / encrypted blobs) are included only in the
# encrypted backup (include_secrets=True); the plain JSON export
# blanks them out entirely. Plaintext secrets are never stored, so
# they can never be exported either.
BACKUP_TABLES = (
    "panel_admins",
    "gateways", "nodes", "resellers", "reseller_nodes", "node_users",
    "sub_themes", "node_events", "gateway_join_codes",
    "trial_identities", "sales_offers", "sales_orders",
    "dns_trial_claims", "sales_discounts",
    "sales_wallet_tx", "sales_bot_users", "sales_tickets",
    "sales_invite_codes", "sales_bot_config", "sales_bot_admins",
    "sales_scheduled_broadcasts", "reseller_wallets",
    "reseller_wallet_tx", "reseller_user_billing",
    "sales_gift_codes", "sales_gift_redemptions", "sales_message_log",
)
BACKUP_SECRET_COLUMNS = {
    "panel_admins": ("password_hash",),
    "gateways": ("credential_hash", "provisional_credential_hash",
                 "provisional_credential_enc",
                 "pending_credential_enc", "prev_credential_hash"),
    "node_users": ("sub_token_hash", "sub_token_enc",
                   "reg_password_hash", "reg_password_enc"),
    "resellers": ("password_hash", "bot_token_enc",
                  "sub_domain_token", "bot_gateways_enc",
                  "bot_webhook_secret_hash",
                  "bot_webhook_secret_hash_prev"),
    "gateway_join_codes": ("code_hash",),
}
BACKUP_SECRET_SETTING_KEYS = (
    "admin_password_hash", "totp_secret_enc", "totp_enabled",
    "totp_last_counter", "bot_token_enc",
    "backup_bot_token_enc", "dns_sales_gateways_enc",
    "api_key_hash", "api_key_enc",
)


def _backup_table_rows(conn, table, include_secrets):
    rows = []
    for row in conn.execute(
            "SELECT * FROM %s ORDER BY rowid" % table).fetchall():
        item = dict(row)
        if not include_secrets:
            for column in BACKUP_SECRET_COLUMNS.get(table, ()):
                item.pop(column, None)
        rows.append(item)
    return rows


def build_central_backup(app, conn, include_secrets=False):
    """Central backup dict (format RMD-PANEL-CENTRAL-BACKUP-2).

    Covers gateways/nodes (master and reseller-owned), assigned
    users, resellers + their node assignments, subscription themes,
    node events, join codes, sales offers/orders and settings.
    The plain export (include_secrets=False) carries no credential/
    password hashes and no encrypted token blobs; the encrypted
    backup includes them so restore_central_backup() can bring the
    panel back with nodes still connected.
    """
    settings = {key: get_setting(conn, key, "")
                for key in SAFE_SETTING_KEYS}
    if include_secrets:
        for key in BACKUP_SECRET_SETTING_KEYS:
            settings[key] = get_setting(conn, key, "")
    backup = {
        "format": "RMD-PANEL-CENTRAL-BACKUP-2",
        "exported_at": app.now(),
        "panel": "RMD PANEL",
        "central_url": app.cfg.get("central_url") or CENTRAL_URL,
        "includes_secrets": bool(include_secrets),
        "settings": settings,
    }
    for table in BACKUP_TABLES:
        backup[table] = _backup_table_rows(conn, table,
                                           include_secrets)
    return backup


def restore_central_backup(app, conn, data):
    """Restore a build_central_backup() dict into conn.

    Insert-or-replace by primary key, in FK order, only known
    tables/columns. Caller commits. Returns {section: row_count}.
    A plain (secret-less) backup restores structure and data but
    gateways come back awaiting a fresh join and resellers need a
    password reset; only the encrypted backup restores credentials.
    Encrypted blobs in the backup need the same secret material
    (RMD_BOT_SECRET_KEY / bot-secret.key) on the target host.
    """
    if not isinstance(data, dict) or data.get("format") not in (
            "RMD-PANEL-CENTRAL-BACKUP-2",
            "RAMBOD-PANEL-CENTRAL-BACKUP-1"):
        raise ValueError("unknown central backup format")
    counts = {}

    def restore_table(table, rows):
        columns = [row[1] for row in conn.execute(
            "PRAGMA table_info(%s)" % table).fetchall()]
        done = 0
        for item in rows or []:
            if not isinstance(item, dict):
                continue
            item = dict(item)
            item.pop("effective_status", None)
            if isinstance(item.get("allowed_plans"), list):
                item["allowed_plans"] = json.dumps(
                    item["allowed_plans"])
            if table == "node_users":
                # Old backups have no download flag: open by
                # default. A present flag is normalised to 0/1.
                item["download_enabled"] = (
                    1 if user_download_enabled(item) else 0)
                try:
                    item["custom_policies"] = \
                        normalize_custom_policies_input(
                            parse_custom_policies(
                                item.get("custom_policies")))
                except Exception:
                    item["custom_policies"] = ""
            if table == "resellers" and not item.get("password_hash"):
                item["password_hash"] = "!reset-required"
            if table == "panel_admins" \
                    and not item.get("password_hash"):
                item["password_hash"] = "!reset-required"
            if table == "gateways" \
                    and not item.get("credential_hash") \
                    and not item.get("provisional_credential_hash"):
                item["approval_status"] = "awaiting_join"
            if table == "sales_orders":
                # Normalise empty/None scope fields on the item
                # itself, before both the collision check below
                # and the insert, so a restored order never lands
                # outside the (owner, payment_method) scope the
                # check used (or violates NOT NULL).
                if not item.get("owner"):
                    item["owner"] = "main"
                if not item.get("payment_method"):
                    item["payment_method"] = "card"
            if table == "sales_orders" and item.get("gateway_txn"):
                # Old backups may carry a gateway_txn already held
                # by another order; suffix it instead of letting
                # INSERT OR REPLACE delete the holder via the
                # unique index.
                _txn = str(item["gateway_txn"])
                _owner = item["owner"]
                _method = item["payment_method"]
                if conn.execute(
                        "SELECT 1 FROM sales_orders WHERE owner=? "
                        "AND payment_method=? AND gateway_txn=? "
                        "AND id<>?",
                        (_owner, _method, _txn,
                         item.get("id") or "")).fetchone():
                    _candidate = "%s#dup-%s" % (
                        _txn, item.get("id") or "restore")
                    while conn.execute(
                            "SELECT 1 FROM sales_orders WHERE "
                            "owner=? AND payment_method=? AND "
                            "gateway_txn=?",
                            (_owner, _method,
                             _candidate)).fetchone():
                        _candidate += "#dup"
                    item["gateway_txn"] = _candidate
            keys = [k for k in item if k in columns]
            if not keys:
                continue
            conn.execute(
                "INSERT OR REPLACE INTO %s(%s) VALUES(%s)"
                % (table, ",".join(keys),
                   ",".join("?" for _ in keys)),
                [item[k] for k in keys])
            done += 1
        counts[table] = done

    for table in BACKUP_TABLES:
        restore_table(table, data.get(table))
    # Restored users/nodes may differ from what nodes last applied
    # (including download flags from an older backup): force a
    # fresh snapshot on the next heartbeat.
    gateway_cols = {row[1] for row in conn.execute(
        "PRAGMA table_info(gateways)").fetchall()}
    if "config_version" in gateway_cols:
        conn.execute(
            "UPDATE gateways SET config_version=config_version+1")
    settings = data.get("settings") or {}
    allowed = set(SAFE_SETTING_KEYS) | set(BACKUP_SECRET_SETTING_KEYS)
    restored_settings = 0
    for key, value in settings.items():
        if key in allowed and isinstance(value, str):
            set_setting(conn, key, value)
            restored_settings += 1
    counts["settings"] = restored_settings
    _migrate_gaming_only(conn)
    return counts


def verify_backup_restore(app, conn):
    """Encrypt, decrypt and restore into a throwaway database."""
    payload = json.dumps(
        build_central_backup(app, conn, include_secrets=True),
        ensure_ascii=False).encode("utf-8")
    plain = decrypt_backup(app, encrypt_backup(app, payload))
    if plain is None:
        raise ValueError("backup decrypt verification failed")
    data = json.loads(plain.decode("utf-8"))
    temp = sqlite3.connect(":memory:")
    temp.row_factory = sqlite3.Row
    try:
        temp.executescript(SCHEMA)
        counts = restore_central_backup(app, temp, data)
        integrity = temp.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise ValueError("restored database integrity check failed")
        return counts
    finally:
        temp.close()


def _backup_key(app, salt, iterations):
    material = _secret_material(app, create=True)
    return hashlib.pbkdf2_hmac("sha256", material, salt, iterations)


def encrypt_backup(app, plaintext_bytes):
    """Encrypt a backup for Telegram/download. Documented format:

    JSON envelope {format, kdf, iterations, salt, nonce, ciphertext,
    tag} (base64url fields). Key = PBKDF2-HMAC-SHA256 over the secret
    material that lives OUTSIDE the DB (RMD_BOT_SECRET_KEY or the
    bot-secret.key file); HMAC-SHA256 counter-mode keystream with
    encrypt-then-MAC. Recovery needs that same secret file/env plus
    decrypt_backup().
    """
    iterations = 200000
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    master = _backup_key(app, salt, iterations)
    enc_key = hmac.new(master, b"backup-enc", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"backup-mac", hashlib.sha256).digest()
    stream = b""
    counter = 0
    while len(stream) < len(plaintext_bytes):
        stream += hmac.new(enc_key, nonce + counter.to_bytes(4, "big"),
                           hashlib.sha256).digest()
        counter += 1
    ciphertext = bytes(a ^ b for a, b in zip(plaintext_bytes, stream))
    tag = hmac.new(mac_key, salt + nonce + ciphertext,
                   hashlib.sha256).digest()
    envelope = {
        "format": "RMD-BACKUP-1",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "salt": b64url_nopad(salt),
        "nonce": b64url_nopad(nonce),
        "ciphertext": b64url_nopad(ciphertext),
        "tag": b64url_nopad(tag),
    }
    return json.dumps(envelope, indent=2).encode("utf-8")


def decrypt_backup(app, envelope_bytes):
    """Reverse encrypt_backup(); returns bytes or None on tamper."""
    try:
        envelope = json.loads(envelope_bytes.decode("utf-8"))
        if envelope.get("format") not in ("RMD-BACKUP-1",
                                          "RAMBOD-BACKUP-1"):
            return None
        salt = b64_decode_loose(envelope["salt"])
        nonce = b64_decode_loose(envelope["nonce"])
        ciphertext = b64_decode_loose(envelope["ciphertext"])
        tag = b64_decode_loose(envelope["tag"])
        master = _backup_key(app, salt, int(envelope["iterations"]))
        enc_key = hmac.new(master, b"backup-enc",
                           hashlib.sha256).digest()
        mac_key = hmac.new(master, b"backup-mac",
                           hashlib.sha256).digest()
        expected = hmac.new(mac_key, salt + nonce + ciphertext,
                            hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            return None
        stream = b""
        counter = 0
        while len(stream) < len(ciphertext):
            stream += hmac.new(enc_key,
                               nonce + counter.to_bytes(4, "big"),
                               hashlib.sha256).digest()
            counter += 1
        return bytes(a ^ b for a, b in zip(ciphertext, stream))
    except Exception:
        return None


def send_backup_to_telegram(app, conn, transport=None):
    """Send the encrypted central backup via the backup bot.

    Returns (ok, error). Caller commits. No token in the error text.
    """
    settings = load_backup_settings(app, conn, include_token=True)
    if not settings["token"] or not settings["recipient_id"]:
        error = "backup bot token/recipient is not configured"
        set_setting(conn, "backup_last_status", "error")
        set_setting(conn, "backup_last_error", error)
        return False, error
    payload = json.dumps(build_central_backup(app, conn, include_secrets=True),
                         ensure_ascii=False, indent=2).encode("utf-8")
    encrypted = encrypt_backup(app, payload)
    filename = "rmd-panel-backup-%s.json.enc" % datetime.fromtimestamp(
        app.now(), TEHRAN).strftime("%Y%m%d-%H%M")
    try:
        telegram_send_document(
            settings["token"], settings["recipient_id"], filename,
            encrypted,
            caption="RMD PANEL encrypted central backup",
            transport=transport if transport is not None
            else app.telegram_transport())
    except RuntimeError as exc:
        error = str(exc)[:300]
        set_setting(conn, "backup_last_status", "error")
        set_setting(conn, "backup_last_error", error)
        return False, error
    set_setting(conn, "backup_last_status", "ok")
    set_setting(conn, "backup_last_error", "")
    set_setting(conn, "backup_last_sent_at", app.now())
    return True, ""


def process_scheduled_backup(app, conn, transport=None):
    settings = load_backup_settings(app, conn)
    if not settings["enabled"] or settings["schedule"] == "manual":
        return False
    interval = 86400 if settings["schedule"] == "daily" else 7 * 86400
    last = settings["last_sent_at"]
    if last.isdigit() and app.now() - int(last) < interval:
        return False
    attempt = get_setting(conn, "backup_last_attempt_at", "")
    if attempt.isdigit() and app.now() - int(attempt) < 3600:
        return False
    set_setting(conn, "backup_last_attempt_at", app.now())
    ok, _error = send_backup_to_telegram(app, conn, transport=transport)
    return ok


def _sales_periodic(app, conn, transport=None):
    """DNS-sales reminders + reseller webhook repair (no cron)."""
    try:
        import dns_sales
        dns_sales.process_auto_receipts(app, conn,
                                        transport=transport)
        dns_sales.process_auto_renew(app, conn,
                                     transport=transport)
        sent = dns_sales.process_sales_reminders(
            app, conn, transport=transport)
        dns_sales.process_daily_report(
            app, conn, transport=transport)
        dns_sales.process_scheduled_broadcasts(
            app, conn, transport=transport)
        dns_sales.check_panel_cap_alert(
            app, conn, transport=transport)
        dns_sales.maybe_sync_reseller_webhooks(app, conn)
        return sent
    except Exception:
        return 0


def process_auto_update(app, conn, opener=None):
    """Install the official update when auto_update_enabled is on.

    Throttled to one attempt per 6 hours (the update check itself is
    cached the same way); apply_panel_update verifies the checksum
    and rolls back on failure. Returns True when an update ran.
    """
    if not get_bool_setting(conn, "auto_update_enabled", False):
        return False
    last = get_setting(conn, "auto_update_last_attempt_at", "")
    if last.isdigit() and app.now() - int(last) < 6 * 3600:
        return False
    set_setting(conn, "auto_update_last_attempt_at", app.now())
    conn.commit()
    status = panel_update_status(app, conn, opener=opener)
    if not status.get("available"):
        return False
    ok, message = apply_panel_update(app, conn, opener=opener)
    set_setting(conn, "auto_update_last_result",
                ("ok: " if ok else "failed: ") + message[:300])
    conn.commit()
    return ok


def process_periodic(app, conn, transport=None):
    """DNS/reseller reminders, scheduled backup and retry queue."""
    bill_all_reseller_wallets(conn, app.now())
    try:
        process_auto_update(app, conn)
    except Exception:
        conn.rollback()
    result = {
        "reminders": 0,
        "sales_reminders": _sales_periodic(app, conn, transport),
        "heartbeat_lost": process_node_monitoring(
            app, conn, transport),
        "backup_sent": process_scheduled_backup(app, conn, transport),
        "notifications_retried": retry_admin_notifications(
            app, conn, transport),
    }
    set_setting(conn, "last_periodic_check", app.now())
    return result


def maybe_process_periodic(app, conn, interval=300):
    """Run due sales reminders/backup without a manually set cron.

    The due check is claimed atomically (BEGIN IMMEDIATE + stamp +
    commit) before any work runs, so two concurrent requests cannot
    both enter periodic and double-charge auto-renewals.
    """
    now = app.now()
    try:
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
            last = get_setting(conn, "last_periodic_check", "")
            if last.isdigit() and now - int(last) < interval:
                conn.rollback()
                return None
            set_setting(conn, "last_periodic_check", now)
            conn.commit()
        else:
            last = get_setting(conn, "last_periodic_check", "")
            if last.isdigit() and now - int(last) < interval:
                return None
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return None
    try:
        result = process_periodic(app, conn)
        conn.commit()
    except Exception:
        conn.rollback()
        return None
    return result


# --------------------------------------------------------------------------
# HTML rendering (black neon theme; EN default, FA option)
# --------------------------------------------------------------------------

CSS = """
@font-face{font-family:'Vazirmatn';src:url('/assets/vazirmatn-var.woff2') format('woff2');font-weight:100 900;font-style:normal;font-display:swap}
*{box-sizing:border-box}
:root{--bg:#07090b;--panel:#0c0f12;--panel2:#101418;--line:#1d242a;--line2:#28323a;--text:#e9f1ef;--muted:#8d9d97;--faint:#64746d;--danger:#ff526d}
html{scrollbar-color:#2a353d transparent}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0;font-family:'Vazirmatn',Tahoma,'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);font-size:14.5px;line-height:1.85;font-weight:500;font-variant-numeric:tabular-nums;font-synthesis:none;text-rendering:optimizeLegibility;-webkit-font-smoothing:antialiased;background-image:radial-gradient(820px 360px at 88% -12%,color-mix(in srgb,var(--neon) 9%,transparent),transparent 62%)}
a{color:var(--neon);text-decoration:none}a:hover{text-decoration:underline}
[dir=rtl] *{letter-spacing:0!important}
b,strong{font-weight:700}
h1{font-size:21px;margin:0;font-weight:800;line-height:1.55}
h2{font-size:16px;margin:0 0 8px;font-weight:800;line-height:1.65}
h3{font-size:13px;margin:22px 0 4px;font-weight:750;color:#cfe0da}
p{margin:6px 0}.muted{color:var(--muted)}.small{font-size:13px;line-height:1.85}
.mono{direction:ltr;unicode-bidi:isolate;font-family:ui-monospace,'Cascadia Mono',Consolas,'Vazirmatn',monospace;word-break:break-all;font-size:12.5px}
/* ---- clean shell: narrow sidebar + simple topbar ---- */
.shell{display:flex;min-height:100vh}
.sidebar{position:sticky;top:0;height:100vh;overflow-y:auto;width:224px;flex:0 0 224px;display:flex;flex-direction:column;padding:18px 14px;border-inline-end:1px solid var(--line);background:rgba(9,11,13,.96);z-index:30}
.side-brand{display:flex;align-items:center;gap:10px;padding:2px 8px 18px;color:#fff}
.side-brand img{width:46px;height:46px;object-fit:cover;object-position:left center;border-radius:10px;flex:0 0 auto}
.side-brand .name{font-weight:850;font-size:14.5px;line-height:1.35;letter-spacing:.4px}
.side-brand .sub{color:var(--faint);font-size:11.5px;line-height:1.4}
.side-nav{display:flex;flex-direction:column;gap:3px}
.side-nav a{display:flex;align-items:center;gap:11px;padding:9px 12px;border-radius:10px;color:#b9c8c2;font-weight:600}
.side-nav a svg{width:19px;height:19px;flex:0 0 19px;opacity:.85}
.side-nav a:hover{background:#12181d;text-decoration:none;color:#fff}
.side-nav a.active{background:color-mix(in srgb,var(--neon) 13%,#0a0f10);color:var(--neon)}
.side-foot{margin-top:auto;padding:12px 10px 2px;border-top:1px solid var(--line);color:var(--faint);font-size:12px;display:flex;align-items:center;gap:8px}
.main-wrap{flex:1;min-width:0;display:flex;flex-direction:column}
.topbar{position:sticky;top:0;z-index:25;display:flex;align-items:center;gap:14px;padding:11px 26px;border-bottom:1px solid var(--line);background:rgba(7,9,11,.88);backdrop-filter:blur(10px)}
.top-search{flex:0 1 340px;display:flex;align-items:center;gap:8px;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:0 12px;color:var(--faint)}
.top-search svg{width:16px;height:16px;flex:0 0 16px}
.top-search input{border:0;background:transparent;padding:8px 0;width:100%;color:var(--text);font:inherit;outline:none}
.top-search input::placeholder{color:var(--faint)}
.top-actions{margin-inline-start:auto;display:flex;align-items:center;gap:14px}
.lang-switch{color:var(--faint);font-size:13px;font-weight:650;white-space:nowrap}
.lang-switch a{color:var(--muted);padding:3px 2px}.lang-switch a.on{color:var(--neon)}
.profile{position:relative}
.profile>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:9px;padding:4px 6px;border-radius:10px}
.profile>summary::-webkit-details-marker{display:none}
.profile>summary:hover{background:#12181d}
.avatar{width:32px;height:32px;border-radius:50%;display:grid;place-items:center;background:color-mix(in srgb,var(--neon) 18%,#0a0f10);color:var(--neon);font-weight:850;font-size:13px;border:1px solid color-mix(in srgb,var(--neon) 40%,transparent)}
.profile .who{line-height:1.35}.profile .who b{display:block;font-size:13px}.profile .who span{color:var(--faint);font-size:11.5px}
main{width:100%;max-width:1080px;margin:0 auto;padding:26px 26px 64px}
main.narrow{max-width:460px;padding-top:9vh}
/* ---- surfaces ---- */
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px;margin-bottom:16px}
.page-head{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;margin-bottom:18px}
.page-head .sub{color:var(--muted);font-size:13px;margin-top:2px}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:16px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 18px}
.stat .label{color:var(--muted);font-size:12.5px;font-weight:650}
.stat .value{font-size:27px;font-weight:850;line-height:1.4;color:#fff}
.stat .hint{color:var(--faint);font-size:12px}
.bot-strip{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.status-dot{width:10px;height:10px;border-radius:50%;background:#5c6b64;flex:0 0 10px}
.status-dot.ok{background:var(--neon);box-shadow:0 0 10px var(--neon)}
.status-dot.err{background:var(--danger);box-shadow:0 0 10px var(--danger)}
/* ---- buttons: one primary, quiet ghosts ---- */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;background:var(--neon);color:#02141a;border:1px solid transparent;padding:8px 18px;border-radius:10px;cursor:pointer;font:inherit;font-weight:750;line-height:1.6;white-space:nowrap}
.btn:hover{filter:brightness(1.1);text-decoration:none}
.btn.ghost{background:transparent;color:#cfddd8;border-color:var(--line2);font-weight:650}
.btn.ghost:hover{background:#141b20;filter:none}
.btn.danger{background:transparent;color:var(--danger);border-color:color-mix(in srgb,var(--danger) 45%,transparent)}
.btn.danger:hover{background:color-mix(in srgb,var(--danger) 10%,transparent);filter:none}
.btn.danger-solid{background:var(--danger);color:#1a0508}
.confirm-body{color:#cfddd8;line-height:1.9;white-space:pre-line;margin:4px 0 0}
.btn.small{padding:5px 13px;font-size:13px;border-radius:9px}
.btn.block{width:100%}
.icon-btn{display:inline-grid;place-items:center;width:34px;height:34px;border-radius:9px;border:1px solid transparent;background:transparent;color:var(--muted);cursor:pointer;font-size:17px;line-height:1}
.icon-btn:hover{background:#151c21;color:#fff}
.split{display:inline-flex;position:relative}
.split .btn:first-child{border-start-end-radius:0;border-end-end-radius:0}
.split .split-toggle{border-start-start-radius:0;border-end-start-radius:0;padding:8px 10px;border-inline-start:1px solid rgba(0,0,0,.25)}
.form-foot{display:flex;justify-content:flex-end;flex-wrap:wrap;gap:10px;margin-top:20px;padding-top:16px;border-top:1px solid var(--line)}
.card-foot{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px;padding-top:14px;border-top:1px solid var(--line)}
/* ---- forms ---- */
label{display:block;margin:14px 0 6px;color:#c3d0ca;font-size:13.5px;font-weight:650;line-height:1.7;text-align:start}
input,select,textarea{width:100%;padding:10px 12px;border-radius:10px;border:1px solid var(--line2);background:#090c0e;color:var(--text);font-family:'Vazirmatn',Tahoma,'Segoe UI',system-ui,sans-serif;font-size:14.5px;font-weight:550;line-height:1.65;font-variant-numeric:tabular-nums}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--neon);box-shadow:0 0 0 2px color-mix(in srgb,var(--neon) 25%,transparent)}
input[type=checkbox],input[type=radio]{width:auto;accent-color:var(--neon)}
input[type=color]{height:42px;padding:4px;cursor:pointer}
select{cursor:pointer}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:0 16px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}
.check{display:flex;align-items:center;gap:9px;margin:14px 0 4px;color:#cfddd8;font-size:13.5px;cursor:pointer}
.check input{width:17px;height:17px;flex:0 0 17px}
.switches{display:flex;gap:8px;flex-wrap:wrap;margin:4px 0}
.switch{position:relative;margin:0!important}
.switch input{position:absolute;opacity:0;pointer-events:none}
.switch span{display:inline-block;padding:6px 15px;border:1px solid var(--line2);border-radius:999px;background:#0a0d10;color:#aebbb6;cursor:pointer;font-size:13px;font-weight:650}
.switch input:checked+span{border-color:var(--neon);color:#02141a;background:var(--neon);font-weight:800}
.switch input:focus-visible+span{outline:2px solid #fff;outline-offset:2px}
details.advanced{border:1px solid var(--line);border-radius:12px;padding:12px 16px;margin:16px 0 4px;background:rgba(255,255,255,.012)}
details.advanced>summary{cursor:pointer;font-weight:700;color:#c9d6d1;font-size:13.5px;list-style:none;display:flex;align-items:center;gap:8px}
details.advanced>summary::-webkit-details-marker{display:none}
details.advanced>summary::after{content:'▾';color:var(--faint);margin-inline-start:auto}
details.advanced[open]>summary{margin-bottom:8px}
details.advanced[open]>summary::after{content:'▴'}
.text-lang-toggle{display:flex;gap:8px;margin:8px 0 12px}
.text-lang-toggle .btn.active{border-color:var(--neon);color:var(--neon)}
.bot-text textarea{width:100%}
.text-tools{display:flex;gap:8px;margin-top:6px;flex-wrap:wrap}
.text-preview{white-space:pre-wrap;border:1px dashed var(--line2);border-radius:10px;padding:10px 12px;margin-top:8px;color:var(--muted);font-size:13px;overflow-wrap:anywhere}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
.toolbar .search{flex:1 1 240px;position:relative}
.toolbar .search input{padding-inline-start:36px}
.toolbar .search svg{position:absolute;inset-inline-start:12px;top:50%;transform:translateY(-50%);width:16px;height:16px;color:var(--faint)}
.toolbar select{width:auto;flex:0 1 180px}
/* ---- tables ---- */
.table-wrap{overflow-x:auto;margin:0 -6px;padding:0 6px}
table{width:100%;border-collapse:collapse}
th,td{padding:11px 10px;border-bottom:1px solid var(--line);text-align:start;vertical-align:middle}
th{color:var(--faint);font-weight:650;font-size:12px;padding-top:4px;padding-bottom:8px;white-space:nowrap}
tbody tr:hover td{background:rgba(255,255,255,.016)}
tbody tr:last-child td{border-bottom:0}
td .sub{display:block;color:var(--faint);font-size:12px;line-height:1.6}
[dir=rtl] td .sub{text-align:right}[dir=ltr] td .sub{text-align:left}
tbody td a{color:var(--text);font-weight:700}
tbody td a:hover{color:var(--neon);text-decoration:none}
td details>summary{white-space:nowrap}
td.actions-cell{width:46px;text-align:end}
.badge{display:inline-flex;align-items:center;gap:6px;padding:2px 11px;border-radius:999px;font-size:12px;font-weight:700;white-space:nowrap}
.badge::before{content:'';width:6px;height:6px;border-radius:50%;background:currentColor}
.b-active,.b-approved{background:color-mix(in srgb,var(--neon) 14%,#0a0f10);color:var(--neon)}
.b-pending_activation,.b-pending{background:#2a2210;color:#f0c75e}
.b-disabled{background:#2e2410;color:#d9a441}
.b-paused{background:#241a38;color:#c4a6ff}
.b-revoked,.b-rejected,.b-cancelled{background:#331417;color:#ff8b96}
.b-expired{background:#1e2429;color:#93a29b}
/* ---- three-dot / dropdown menus ---- */
.menu-wrap{position:relative;display:inline-block}
.menu-wrap>summary{list-style:none;cursor:pointer}
.menu-wrap>summary::-webkit-details-marker{display:none}
.menu{position:absolute;inset-inline-end:0;top:calc(100% + 6px);z-index:40;max-height:72vh;overflow-y:auto;min-width:216px;background:#10151a;border:1px solid var(--line2);border-radius:12px;padding:6px;box-shadow:0 18px 44px rgba(0,0,0,.55)}
.menu form{margin:0}
.menu-item{display:flex;align-items:center;gap:9px;width:100%;text-align:start;background:none;border:0;color:#d5e2dd;font:inherit;font-size:13.5px;font-weight:600;padding:8px 11px;border-radius:8px;cursor:pointer;white-space:nowrap}
.menu-item:hover{background:#182027;text-decoration:none;color:#fff}
.menu-item.danger{color:#ff8b96}.menu-item.danger:hover{background:#2c1418;color:#ffb4ae}
.menu-sep{height:1px;background:var(--line);margin:5px 4px}
/* ---- tabs ---- */
.tabs{display:inline-flex;gap:4px;flex-wrap:wrap;margin:0 0 18px;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:4px}
.tabs a{padding:7px 17px;border-radius:9px;color:var(--muted);font-weight:650}
.tabs a:hover{color:#fff;text-decoration:none}
.tabs a.active{background:color-mix(in srgb,var(--neon) 14%,#0a0f10);color:var(--neon)}
/* ---- modal / drawer ---- */
.modal{position:fixed;inset:0;z-index:60;display:none;align-items:flex-start;justify-content:center;padding:5vh 16px 16px;background:rgba(3,5,6,.72);backdrop-filter:blur(3px);overflow-y:auto}
.modal.open{display:flex}
.modal-box{background:var(--panel2);border:1px solid var(--line2);border-radius:16px;width:100%;max-width:560px;padding:22px;box-shadow:0 28px 70px rgba(0,0,0,.6);animation:rise .16s ease}
@keyframes rise{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.modal-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:8px}.modal-head h2{font-size:18px;font-weight:800;line-height:1.6;margin:0}.modal form:has(>.delivery-card){display:flex;flex-direction:column}.modal form>.delivery-card{order:-1;margin-top:0!important}
/* ---- misc ---- */
.alert{padding:11px 15px;border-radius:11px;margin-bottom:14px;font-size:13.5px}
.alert.err{background:#331417;color:#ffb4ae}
.alert.ok{background:color-mix(in srgb,var(--neon) 12%,#0a0f10);color:var(--neon)}
.alert.warn{background:#2e2410;color:#f0c75e}
.keybox{direction:ltr;text-align:left;background:#07090b;border:1px dashed color-mix(in srgb,var(--neon) 60%,transparent);border-radius:11px;padding:14px;font-family:ui-monospace,'Cascadia Mono',Consolas,'Vazirmatn',monospace;word-break:break-all;font-size:13.5px;margin:12px 0}
dl{display:grid;grid-template-columns:200px 1fr;gap:7px 16px;margin:10px 0}
dt{color:var(--muted)}dd{margin:0}
.swatches{display:flex;gap:9px;flex-wrap:wrap;margin-top:6px}
.swatch{width:38px;height:38px;border-radius:11px;border:2px solid var(--line2);cursor:pointer;padding:0}
.swatch:hover{border-color:#fff}
.empty{text-align:center;color:var(--muted);padding:34px 12px}
.link-list{display:flex;flex-wrap:wrap;gap:6px 18px;margin:8px 0}
.brand-hero{text-align:center;margin-bottom:18px}
.brand-hero img{width:auto;max-width:min(260px,84vw);height:76px;border-radius:16px;object-fit:contain}

/* ---- sale-package cards (the one pricing editor) ---- */
.offer-card{border:1px solid var(--line2);border-radius:14px;padding:16px;margin-bottom:14px;background:rgba(255,255,255,.014)}
.offer-card.has-error{border-color:color-mix(in srgb,var(--danger) 65%,transparent)}
.offer-head{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:6px}
.offer-title{font-size:15px;line-height:1.7;flex:1 1 220px;min-width:0}
.offer-enabled{display:flex;align-items:center;gap:8px;margin:0;cursor:pointer;color:#cfddd8;font-weight:700}
.offer-enabled input{position:absolute;opacity:0;pointer-events:none}
.offer-switch{position:relative;width:46px;height:26px;border-radius:999px;background:#1c252c;border:1px solid var(--line2);flex:0 0 46px;transition:.15s}
.offer-switch::after{content:'';position:absolute;top:2px;inset-inline-start:2px;width:20px;height:20px;border-radius:50%;background:#8d9d97;transition:.15s}
.offer-enabled input:checked+.offer-switch{background:color-mix(in srgb,var(--neon) 55%,#0a0f10);border-color:var(--neon)}
.offer-enabled input:checked+.offer-switch::after{transform:translateX(-20px);background:var(--neon)}
[dir=ltr] .offer-enabled input:checked+.offer-switch::after{transform:translateX(20px)}
.offer-field{margin-top:12px;min-width:0}
.offer-label{display:block;color:#aebbb6;font-size:13px;font-weight:650;margin-bottom:6px}
.offer-chip span{padding:9px 20px;font-size:14px;white-space:nowrap}
.offer-quick-row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px}
.offer-pair{display:grid;grid-template-columns:1fr 1fr;gap:0 14px}
.offer-pair label{margin-top:0}
.offer-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:0 16px}
.offer-unlimited{margin:0 0 8px}
.offer-card input:disabled{opacity:.45}
.offer-labels{margin-top:14px}
.offer-labels>summary{cursor:pointer;color:var(--muted);font-size:13px;font-weight:650}
.offer-preview{margin-top:14px;border:1px dashed var(--line2);border-radius:12px;padding:12px 14px;background:#090c0e}
.offer-preview-chosen{font-weight:700;margin-bottom:8px;overflow-wrap:anywhere}
.offer-preview-btn{border:1px solid var(--line2);border-radius:10px;padding:7px 12px;text-align:center;margin-top:6px;color:#cfddd8;background:#10151a;overflow-wrap:anywhere}
.offer-preview-off{color:#f0c75e;font-size:12.5px;margin-top:8px}
.offer-errors{margin-top:12px;background:#331417;color:#ffb4ae;border-radius:10px;padding:9px 13px;font-size:13.5px}
.offer-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px}
@media(max-width:560px){.offer-card{padding:14px}.offer-pair{grid-template-columns:1fr 1fr}.offer-chip{flex:1 1 30%}.offer-chip span{display:block;text-align:center;padding:10px 4px;font-size:13px}}
@media(min-width:700px){.offer-price-field input{margin-top:32px}}
@media(max-width:980px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:860px){
.sidebar{position:fixed;inset-inline:0;bottom:0;top:auto;height:auto;width:auto;flex:none;flex-direction:row;padding:6px 8px calc(6px + env(safe-area-inset-bottom));border-inline-end:0;border-top:1px solid var(--line)}
.side-brand,.side-foot{display:none}
.side-nav{flex-direction:row;flex:1;gap:2px}
.side-nav a{flex:1;flex-direction:column;gap:2px;padding:7px 2px;font-size:11.5px;border-radius:10px}
.side-nav a svg{width:20px;height:20px}
.topbar{padding:10px 14px}.top-search{flex:1}
.profile .who{display:none}
main{padding:18px 14px 110px}
.card{padding:16px}
.grid2{grid-template-columns:1fr}
dl{grid-template-columns:1fr;gap:1px 0}dt{margin-top:9px}
.table-wrap{overflow-x:auto;margin:0 -16px;padding:0 16px}
.table-wrap:has(table.responsive){overflow:visible;margin:0;padding:0}
.table-wrap table:not(.responsive){min-width:540px}
table.responsive thead{display:none}
table.responsive tr{display:block;border:1px solid var(--line);border-radius:13px;padding:8px 13px;margin-bottom:11px;background:rgba(255,255,255,.012);position:relative}
table.responsive td{display:flex;justify-content:space-between;align-items:center;gap:16px;border:0;padding:5px 0;text-align:end}
table.responsive td::before{content:attr(data-label);color:var(--faint);font-size:12px;font-weight:650;text-align:start}
table.responsive td:first-child{padding-inline-end:42px}
table.responsive td.actions-cell{position:absolute;top:6px;inset-inline-end:6px;padding:0;width:auto}
table.responsive td.actions-cell::before{display:none}
table.responsive td.actions-cell:has(button.btn){position:static;justify-content:flex-end;padding-top:8px}
.menu{min-width:200px}
.modal{padding:0;align-items:flex-end}
.modal-box{max-width:none;border-radius:18px 18px 0 0;max-height:92vh;overflow-y:auto}
.tabs{display:flex;width:100%}.tabs a{flex:1;text-align:center;padding:7px 4px}
.toolbar select{flex:1 1 40%}
}

/* ---- Mobile hardening (320-430px, RTL + LTR) ----
   No horizontal page scroll, no clipped cards/topbar; every table
   becomes stacked cards and modals are safe full-width sheets.
   overflow-x:clip keeps the sticky topbar/bottom-nav working. */
html,body{overflow-x:clip;max-width:100%}
img,video{max-width:100%}
.shell,main,.card,.stat,.page-head>div,details.advanced{min-width:0}
.top-search{min-width:0}
.top-search input{min-width:0}
.top-actions{flex:none}
.btn,.split,.tabs{max-width:100%}
input,select,textarea{min-width:0;max-width:100%}
.menu{max-width:calc(100vw - 24px)}
.menu-item{white-space:normal;overflow-wrap:anywhere}
.modal-box{max-width:min(560px,calc(100vw - 32px))}
td,th,.stat .value,.alert,dd,.keybox{overflow-wrap:anywhere}
.badge{white-space:normal;text-align:center}
.toolbar>*,.toolbar .search,.toolbar select{min-width:0}
.grid{grid-template-columns:repeat(auto-fit,minmax(min(210px,100%),1fr))}
.offer-grid{grid-template-columns:repeat(auto-fit,minmax(min(170px,100%),1fr))}
.offer-pair>*{min-width:0}
details.advanced>summary{overflow-wrap:anywhere}

@media(max-width:860px){
.topbar{gap:8px;padding:10px 12px}
.top-search{flex:1 1 auto;min-width:0;padding:0 10px}
.top-actions{gap:10px}
.lang-switch{font-size:12.5px}
.profile>summary{padding:4px 2px}
input,select,textarea,.top-search input{font-size:16px}
main{padding:16px 12px calc(104px + env(safe-area-inset-bottom))}
.card{padding:16px 14px}
.side-nav a{min-width:0}
.side-nav a span{max-width:100%;white-space:normal;overflow-wrap:anywhere;text-align:center;line-height:1.25;font-size:10.5px}
h1{overflow-wrap:anywhere}
.split .btn:first-child{min-width:0;overflow:hidden;text-overflow:ellipsis}
.stats{gap:10px}
.stat{padding:14px 12px}
.stat .label{font-size:12px}
.stat .value{font-size:24px}
.toolbar .search{flex:1 1 100%}
.toolbar select{flex:1 1 40%;min-width:0}
.tabs a{flex:1 1 40%;text-align:center;padding:7px 6px;white-space:nowrap}
.check{align-items:flex-start}
.switch span{padding:6px 12px}
.text-lang-toggle{flex-wrap:wrap}
.form-foot .btn{flex:1 1 auto}
/* every table -> stacked cards, no sideways scroll */
.table-wrap{overflow:visible;margin:0;padding:0}
.table-wrap table:not(.responsive){min-width:0}
table,tbody,thead{display:block;width:100%}
table tr{display:block;border:1px solid var(--line);border-radius:13px;padding:8px 13px;margin-bottom:11px;background:rgba(255,255,255,.012);position:relative}
table td{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:4px 14px;border:0;padding:5px 0;text-align:end;min-width:0}
table td .sub{flex:1 1 100%}
table td::before{content:attr(data-label);color:var(--faint);font-size:12px;font-weight:650;text-align:start;flex:none}
table td:not([data-label]){justify-content:flex-start;text-align:start}
table td:not([data-label])::before{display:none}
table td[colspan]{justify-content:center;text-align:center}
table td:empty{display:none}
table td>*{min-width:0}
table td input,table td select,table td textarea{flex:1 1 140px;width:auto}
tbody tr:hover td{background:none}
table:not(.responsive) tr:has(>th){display:flex;flex-wrap:wrap;gap:2px 14px;border:0;background:none;padding:0 2px;margin-bottom:8px}
table:not(.responsive) th{border:0;padding:0;font-size:11.5px;white-space:normal}
table.responsive thead{display:none}
.menu{min-width:min(200px,calc(100vw - 24px))}
/* modal: bottom sheet, sticky head + actions, safe-area aware */
.modal{padding:0;align-items:flex-end}
.modal-box{max-width:none;width:100%;max-height:94dvh;border-radius:18px 18px 0 0;padding:14px 16px 0;overflow-y:auto}
.modal-head{position:sticky;top:0;background:var(--panel2);padding:4px 0 8px;z-index:2}
.modal-head h2{min-width:0;overflow-wrap:anywhere}
.modal-box .form-foot{position:sticky;bottom:0;background:var(--panel2);padding:14px 0 calc(14px + env(safe-area-inset-bottom));margin-top:16px;z-index:2}
}
/* ---- nodes: cards + logical-node tables ---- */
.node-table .badge{white-space:nowrap}
.node-table td{overflow-wrap:break-word}
.node-table .usage-cell{white-space:nowrap}
details:not([open])>.menu{display:none}

/* ---- clean panel v2: grouped nav, drawer on mobile ---- */
.side-group{color:var(--faint);font-size:11.5px;font-weight:700;margin:14px 12px 6px}
.nav-toggle{position:absolute;opacity:0;pointer-events:none}
.hamburger{display:none}
.scrim{display:none}
.sales-nav{margin:0 0 18px}
.sales-groups{display:flex;gap:4px;flex-wrap:wrap;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:4px}
.sales-groups a{padding:8px 16px;border-radius:9px;color:var(--muted);font-weight:700}
.sales-groups a:hover{color:#fff;text-decoration:none}
.sales-groups a.active{background:color-mix(in srgb,var(--neon) 14%,#0a0f10);color:var(--neon)}
.sales-sub{display:flex;gap:4px;flex-wrap:wrap;margin-top:8px}
.sales-sub a{padding:6px 13px;border-radius:999px;color:var(--muted);font-size:13px;font-weight:650;border:1px solid var(--line)}
.sales-sub a:hover{color:#fff;text-decoration:none}
.sales-sub a.active{color:var(--neon);border-color:color-mix(in srgb,var(--neon) 45%,transparent)}
.sales-tree{display:flex;flex-direction:column;gap:2px;margin:14px 0 6px;padding-top:12px;border-top:1px solid var(--line)}
.sidebar .sales-tree a{font-size:13.5px;padding:8px 12px}
.sidebar .sales-tree summary{font-size:13.5px}
.sales-tree .tree-group{color:var(--faint);font-size:11.5px;font-weight:700;margin:10px 10px 4px}
.sales-tree a{display:block;padding:9px 12px;border-radius:10px;color:var(--muted);font-weight:650}
.sales-tree a:hover{color:#fff;text-decoration:none;background:rgba(255,255,255,.04)}
.sales-tree a.active{color:var(--neon);background:color-mix(in srgb,var(--neon) 13%,#0a0f10)}
.sales-tree details.tree-settings{margin-top:6px}
.sales-tree details.tree-settings>summary{cursor:pointer;list-style:none;padding:10px 12px;border-radius:10px;font-weight:800;color:var(--text)}
.sales-tree details.tree-settings>summary::-webkit-details-marker{display:none}
.sales-tree .tree-sub{margin-inline-start:14px;border-inline-start:1px solid var(--line);padding-inline-start:6px;display:flex;flex-direction:column;gap:2px}
.node-list{display:flex;flex-direction:column}
.node-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:12px 2px;border-bottom:1px solid var(--line)}
.node-row:last-child{border-bottom:0}
.node-row .sub{color:var(--faint);font-size:12.5px}
@media(max-width:860px){
 .sidebar{position:fixed;top:0;bottom:0;inset-inline-start:0;height:100dvh;width:min(280px,84vw);flex:none;flex-direction:column;padding:18px 14px calc(18px + env(safe-area-inset-bottom));border-inline-end:1px solid var(--line);border-top:0;z-index:70;transition:transform .2s ease;overflow-y:auto}
 [dir=rtl] .sidebar{transform:translateX(110%)}
 [dir=ltr] .sidebar{transform:translateX(-110%)}
 .nav-toggle:checked~.sidebar{transform:none;box-shadow:0 0 60px rgba(0,0,0,.6)}
 .side-brand,.side-foot{display:flex}
 .side-nav{flex-direction:column;gap:3px}
 .side-nav a{flex:none;flex-direction:row;gap:11px;padding:10px 12px;font-size:14px}
 .side-nav a span{font-size:14px;text-align:start}
 .hamburger{display:grid;place-items:center;width:38px;height:38px;border-radius:10px;border:1px solid var(--line);color:var(--text);cursor:pointer;font-size:19px;flex:0 0 38px}
 .scrim{display:block;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:65;opacity:0;pointer-events:none;transition:opacity .2s}
 .nav-toggle:checked~.scrim{opacity:1;pointer-events:auto}
 main{padding-bottom:40px}
 .sales-groups{display:grid;grid-template-columns:repeat(3,1fr)}
 .sales-groups a{text-align:center;padding:8px 4px;font-size:13px}
 .sales-sub a{flex:1 1 40%;text-align:center}
}

/* ---- Faoxima-style sidebar: sections + collapsible submenus ---- */
.sidebar{width:264px;flex-basis:264px;padding:14px 12px;background:#090b0e}
.side-brand{border:1px solid var(--line);border-radius:13px;padding:8px 12px;margin-bottom:6px;background:rgba(255,255,255,.015)}
.side-brand img{width:44px;height:44px;border-radius:9px;object-fit:cover;object-position:left center}
.side-brand>span:nth-child(2){flex:1;text-align:start}.side-brand .name,.side-brand .sub{display:block;text-align:start}.side-brand .chev{margin-inline-start:auto;color:var(--faint);font-size:15px;line-height:1}
.side-section{color:var(--faint);font-size:12px;font-weight:700;margin:18px 12px 7px}
.side-nav{gap:2px}
.side-nav a,.side-collapse>summary{position:relative;display:flex;align-items:center;gap:11px;padding:10px 12px;border-radius:11px;color:#c3d0ca;font-weight:650;font-size:14px;cursor:pointer;list-style:none}
.side-nav a svg,.side-collapse>summary svg{width:20px;height:20px;flex:0 0 20px;opacity:.9}
.side-nav a:hover,.side-collapse>summary:hover{background:#12181d;text-decoration:none;color:#fff}
.side-nav a.active,.side-collapse>summary.active{background:color-mix(in srgb,var(--neon) 15%,#0a0f10);color:var(--neon)}
.side-nav a.active::before,.side-collapse>summary.active::before{content:'';position:absolute;inset-inline-start:-12px;top:20%;height:60%;width:3.5px;border-radius:99px;background:var(--neon)}
.side-collapse>summary::-webkit-details-marker{display:none}
.side-collapse>summary::after{content:'⌄';margin-inline-start:auto;color:var(--faint);font-size:16px;line-height:1;transition:transform .18s}
.side-collapse[open]>summary::after{transform:rotate(180deg)}
.side-sub{margin:2px 0 4px;margin-inline-start:21px;border-inline-start:1px solid var(--line2);padding-inline-start:8px;display:flex;flex-direction:column;gap:2px}
.side-sub a{display:flex;align-items:center;gap:9px;padding:8px 11px;border-radius:9px;color:var(--muted);font-weight:600;font-size:13.5px}
.side-sub a svg{width:17px;height:17px;flex:0 0 17px}
.side-sub a:hover{background:#12181d;color:#fff;text-decoration:none}
.side-sub a.active{background:color-mix(in srgb,var(--neon) 15%,#0a0f10);color:var(--neon)}
.side-badge{margin-inline-start:auto;background:#1a222a;color:#c3d0ca;border-radius:7px;padding:0 8px;font-size:12px;font-weight:700;line-height:1.7}
.side-foot{justify-content:flex-start;gap:9px;padding:13px 10px 2px;font-size:12.5px}
.side-foot img{width:30px;height:30px;border-radius:7px;object-fit:cover;object-position:left center}
.side-foot .ver{margin-inline-start:auto;color:var(--muted);font-weight:650}
.sales-tree{margin:0;padding:0;border:0;gap:2px}
.sales-tree details.tree-settings{margin:0}
.sales-tree details.tree-settings>summary{position:relative;display:flex;align-items:center;gap:10px;padding:9px 11px;border-radius:10px;font-weight:650;font-size:13.5px;color:#c3d0ca;cursor:pointer;list-style:none}
.sales-tree details.tree-settings>summary svg{width:18px;height:18px;flex:0 0 18px}
.sales-tree details.tree-settings>summary:hover{background:#12181d;color:#fff}
.sales-tree details.tree-settings>summary::after{content:'⌄';margin-inline-start:auto;color:var(--faint);font-size:15px;line-height:1;transition:transform .18s}
.sales-tree details.tree-settings[open]>summary::after{transform:rotate(180deg)}
.sales-tree .tree-sub{margin-inline-start:19px;border-inline-start:1px solid var(--line2);padding-inline-start:8px;gap:2px}
.sales-tree .tree-sub a{display:flex;align-items:center;gap:8px;padding:7.5px 10px;border-radius:9px;font-size:13px}
@media(max-width:860px){.sidebar{width:min(292px,86vw);padding:14px 12px calc(14px + env(safe-area-inset-bottom))}.side-nav a,.side-collapse>summary{font-size:14.5px;padding:11px 12px}}
"""

MSG_FA = {
    "saved": "تغییرات ذخیره شد.",
    "reset": "نصب ریست شد؛ مشتری می‌تواند روی نصب جدید فعال کند. "
             "تاریخ انقضا و قفل دامنه/IP دست نخورده‌اند.",
    "binding_cleared": "قفل دامنه/IP پاک شد؛ در فعال‌سازی بعدی دوباره "
                       "از روی گزارش پنل مشتری قفل می‌شود.",
    "setup_done": "رمز پنل مستر ثبت شد؛ وارد شوید.",
    "logged_out": "خارج شدید.",
    "neon_saved": "رنگ نئون ذخیره و اعمال شد.",
    "bot_saved": "تنظیمات ربات فروش ذخیره شد.",
    "bot_connected": "ربات ذخیره و به تلگرام متصل شد؛ حالا /start را بزنید.",
    "bot_disconnected": "ربات خاموش و اتصال تلگرام آن قطع شد.",
    "bot_connection_error": "تنظیمات ذخیره شد، اما اتصال ربات به تلگرام انجام نشد؛ خطای زیر را بررسی و «تست اتصال» را بزنید.",
    "order_rejected": "سفارش رد شد.",
    "settings_saved": "تنظیمات ذخیره شد.",
    "account_saved": "اطلاعات ورود ذخیره شد.",
    "sessions_revoked": "همه نشست‌ها باطل شدند؛ دوباره وارد شوید.",
    "backup_sent": "بکاپ رمزگذاری‌شده به تلگرام ارسال شد.",
    "backup_verified": "تست بازیابی بکاپ سالم انجام شد.",
    "reminders_processed": "یادآوری‌های انقضا و هشدارها بررسی شدند.",
    "totp_enabled": "ورود دومرحله‌ای فعال شد.",
    "totp_disabled": "ورود دومرحله‌ای غیرفعال شد.",
    "gateway_enabled": "سرور نود فعال شد؛ در اتصال خودکار بعدی اعمال می‌شود.",
    "gateway_disabled": "سرور نود غیرفعال شد؛ در اتصال خودکار بعدی "
                        "(حداکثر حدود ۳۰ ثانیه، وقتی آنلاین است) اعمال می‌شود.",
    "gateway_deleted": "سرور نود و نودها زیر آن حذف شدند و "
                       "کلید اتصال‌اش دیگر کار نمی‌کند.",
    "gateway_credential_revoked": "کلید اتصالٔ سرور نود باطل شد؛ برای "
                                  "وصل‌شدن دوباره باید کد اتصال جدید بگیرد.",
    "gateway_join_code_revoked": "کد اتصال در انتظار سرور نود باطل شد.",
    "node_saved": "نود ذخیره شد؛ تنظیمات جدید در اتصال خودکار بعدی "
                  "سرور نود اعمال می‌شود.",
    "node_enabled": "نود فعال شد؛ در اتصال خودکار بعدی سرور نود اعمال می‌شود.",
    "node_disabled": "نود غیرفعال شد؛ در اتصال خودکار بعدی سرور نود "
                     "اعمال می‌شود.",
    "node_deleted": "نود حذف شد؛ در اتصال خودکار بعدی سرور نود اعمال می‌شود.",
    "gateway_approved": "سرور نود تأیید شد؛ کلید اتصالٔ نهایی و تنظیمات در "
                        "اتصال خودکار بعدی خودش تحویل می‌شود.",
    "gateway_rejected": "سرور نود رد شد؛ تنظیمات و سرویس کاربر تحویل نمی‌شود.",
    "user_saved": "کاربر اختصاص‌یافته ذخیره شد؛ در تنظیمات بعدی اعمال می‌شود.",
    "user_enabled": "کاربر فعال شد؛ در تنظیمات بعدی اعمال می‌شود.",
    "user_disabled": "کاربر غیرفعال شد؛ در تنظیمات بعدی اعمال می‌شود.",
    "user_deleted": "کاربر حذف شد؛ در تنظیمات بعدی اعمال می‌شود.",
    "reseller_saved": "نماینده ذخیره شد.",
    "domain_verified": "دامنه تأیید شد.",
    "domain_failed": "تأیید دامنه ناموفق بود؛ رکورد TXT را بررسی کنید.",
    "reseller_enabled": "نماینده فعال شد.",
    "reseller_disabled": "نماینده غیرفعال شد؛ کاربرانش در تنظیمات بعدی "
                         "غیرفعال می‌شوند.",
    "reseller_deleted": "نماینده حذف شد؛ کاربرانش به مدیر منتقل شدند.",
    "gateway_credential_rotated": "تعویض کلید اتصال شروع شد؛ کلید اتصالٔ جدید در اتصال خودکار بعدی تحویل و قدیمی بعد از اولین استفاده از جدید باطل می‌شود.",
    "advanced_saved": "تنظیمات پیشرفته ذخیره شد؛ در اتصال خودکار بعدی نودها اعمال می‌شود.",
    "cache_cleared": "درخواست خالی‌کردن کش ثبت شد؛ در اتصال خودکار بعدی (heartbeat) روی نودها اعمال می‌شود.",
    "backup_restored": "بکاپ مرکزی بازیابی شد؛ تنظیمات تازه در اتصال خودکار بعدی به نودها می‌رسد.",
    "lockout_unlocked": "قفل ورود باز شد.",
    "api_key_regenerated": "کلید API تازه ساخته شد؛ کلید قبلی دیگر کار نمی‌کند.",
    "admin_saved": "مدیر ذخیره شد.",
    "usage_reset": "مصرف کاربر ریست شد؛ در اتصال خودکار بعدی روی نود هم صفر می‌شود.",
}

MSG_EN = {
    "saved": "Changes saved.",
    "reset": "Installation reset; the customer can activate on a new installation. Expiry and domain/IP binding are unchanged.",
    "binding_cleared": "Domain/IP binding cleared; it locks again on the next activation.",
    "setup_done": "Master credentials saved; log in.",
    "logged_out": "Logged out.",
    "neon_saved": "Neon colour saved and applied.",
    "bot_saved": "Sales-bot settings saved.",
    "bot_connected": "Bot saved and connected to Telegram; send /start now.",
    "bot_disconnected": "Bot turned off and disconnected from Telegram.",
    "bot_connection_error": "Settings saved, but the bot could not connect to Telegram; check the error below and press Test connection.",
    "order_rejected": "Order rejected.",
    "settings_saved": "Settings saved.",
    "account_saved": "Login details saved.",
    "sessions_revoked": "All sessions revoked; log in again.",
    "backup_sent": "Encrypted backup sent to Telegram.",
    "backup_verified": "Backup restore verification passed.",
    "reminders_processed": "Expiry reminders and alerts checked.",
    "totp_enabled": "Two-factor login enabled.",
    "totp_disabled": "Two-factor login disabled.",
    "gateway_enabled": "Gateway enabled; it applies on its next heartbeat.",
    "gateway_disabled": "Gateway disabled; it applies on its next "
                        "heartbeat (at most about 30 seconds while online).",
    "gateway_deleted": "Gateway and its logical nodes deleted; its "
                       "credential no longer works.",
    "gateway_credential_revoked": "Gateway credential revoked; it needs "
                                  "a new join code to reconnect.",
    "gateway_join_code_revoked": "The gateway's pending join code was revoked.",
    "node_saved": "Logical node saved; the new config applies on the "
                  "gateway's next heartbeat.",
    "node_enabled": "Logical node enabled; it applies on the gateway's "
                    "next heartbeat.",
    "node_disabled": "Logical node disabled; it applies on the gateway's "
                     "next heartbeat.",
    "node_deleted": "Logical node deleted; it applies on the gateway's "
                    "next heartbeat.",
    "gateway_approved": "Gateway approved; the final credential and "
                        "config are delivered on its next heartbeat.",
    "gateway_rejected": "Gateway rejected; no config or end-user "
                        "service is delivered.",
    "user_saved": "Assigned user saved; it applies in the next config.",
    "user_enabled": "User enabled; it applies in the next config.",
    "user_disabled": "User disabled; it applies in the next config.",
    "user_deleted": "User deleted; it applies in the next config.",
    "reseller_saved": "Reseller saved.",
    "domain_verified": "Domain verified.",
    "domain_failed": "Domain verification failed; check the TXT record.",
    "reseller_enabled": "Reseller enabled.",
    "reseller_disabled": "Reseller disabled; its users are disabled "
                         "in the next config.",
    "reseller_deleted": "Reseller deleted; its users moved to the "
                        "admin.",
    "gateway_credential_rotated": "Credential rotation started; the new credential is delivered on the next heartbeat and the old one dies when the new one is first used.",
    "advanced_saved": "Advanced settings saved; they apply on the nodes' next heartbeat.",
    "cache_cleared": "Cache clear requested; it applies on the nodes' next heartbeat.",
    "backup_restored": "Central backup restored; nodes pick it up on their next heartbeat.",
    "lockout_unlocked": "Login lockout cleared.",
    "api_key_regenerated": "A new API key was generated; the old key no longer works.",
    "admin_saved": "Admin saved.",
    "usage_reset": "User usage reset; the node zeroes its counter on its next heartbeat.",
}


def msg_text(req, msg):
    lang = getattr(req, "lang", "en")
    table = MSG_EN if lang == "en" else MSG_FA
    return table.get(msg, MSG_FA.get(msg, ""))


ICONS = {
    "dashboard": '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    "orders": '<path d="M5 8h14l-1.2 11a2 2 0 0 1-2 1.8H8.2a2 2 0 0 1-2-1.8L5 8Z"/><path d="M8.5 10V6.5a3.5 3.5 0 0 1 7 0V10"/>',
    "settings": '<circle cx="12" cy="12" r="3.2"/><path d="M12 2.8v3M12 18.2v3M2.8 12h3M18.2 12h3M5.5 5.5l2.1 2.1M16.4 16.4l2.1 2.1M18.5 5.5l-2.1 2.1M7.6 16.4l-2.1 2.1"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.8-3.8"/>',
    "nodes": '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
    "users": '<circle cx="9" cy="8" r="3.5"/><path d="M3 20c.8-3.2 3-4.8 6-4.8s5.2 1.6 6 4.8"/><path d="M16 5.2a3.5 3.5 0 0 1 0 6.3M18.5 15.4c1.4.7 2.3 2 2.7 4.6"/>',
    "resellers": '<path d="M4 20V9l8-5 8 5v11"/><path d="M9.5 20v-6h5v6"/><path d="M2.5 20h19"/>',
    "store": '<path d="M4 7 5.5 3h13L20 7"/><path d="M4 7v13h16V7"/><path d="M4 7a2.7 2.7 0 0 0 5.3 0 2.7 2.7 0 0 0 5.4 0A2.7 2.7 0 0 0 20 7"/><path d="M9.5 20v-6h5v6"/>',
    "wallet": '<path d="M3 7a2 2 0 0 1 2-2h13a1 1 0 0 1 1 1v2"/><path d="M3 7v11a2 2 0 0 0 2 2h15a1 1 0 0 0 1-1v-8a1 1 0 0 0-1-1H5a2 2 0 0 1-2-2Z"/><path d="M16.5 14.5h.01"/>',
    "sliders": '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2.2"/><circle cx="9" cy="17" r="2.2"/>',
    "bot": '<rect x="4" y="8" width="16" height="11" rx="2.5"/><path d="M12 8V4.5"/><circle cx="12" cy="3.5" r="1"/><path d="M9 13.5h.01M15 13.5h.01M9.5 16.5h5"/>',
    "backup": '<ellipse cx="12" cy="5.5" rx="8" ry="3"/><path d="M4 5.5v13c0 1.7 3.6 3 8 3s8-1.3 8-3v-13"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    "appearance": '<circle cx="12" cy="12" r="3.4"/><path d="M12 2.8v2.6M12 18.6v2.6M2.8 12h2.6M18.6 12h2.6M5.2 5.2l1.8 1.8M17 17l1.8 1.8M18.8 5.2 17 7M7 17l-1.8 1.8"/>',
    "update": '<path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 3.5V8h-4.5"/>',
    "api": '<path d="m8 7-5 5 5 5M16 7l5 5-5 5"/>',
    "general": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3Z"/>',
    "profile": '<circle cx="12" cy="8" r="3.6"/><path d="M4.5 20c.9-3.4 3.8-5 7.5-5s6.6 1.6 7.5 5"/>',
    "theme": '<rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M3 9h18M8 9v11"/>',
    "domain": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3Z"/>',
    "prices": '<path d="M3.5 12.5v-9h9L21 12l-8.5 8.5z"/><path d="M7.5 7.5h.01"/>',
    "texts": '<path d="M5 5h14M12 5v14M9 19h6"/>',
    "security": '<path d="M12 3 5 5.8v5.4c0 4.6 3 7.7 7 9.3 4-1.6 7-4.7 7-9.3V5.8z"/><path d="m9 11.8 2.2 2.2L15.5 9.5"/>',
    "stats": '<path d="M4 20V10M10 20V4M16 20v-8M21 20H3"/>',
    "import": '<path d="M12 4v11M7.5 11 12 15.5 16.5 11"/><path d="M4 20h16"/>',
    "sales": '<path d="M4 19V5"/><path d="M4 15c3-2 5 1 8-1s5 1 8-1V5c-3 2-5-1-8 1S7 5 4 7"/><circle cx="17" cy="17" r="3.2"/><path d="m19.4 19.4 2 2"/>',
}


def icon(name):
    return ('<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            'stroke-width="1.8" stroke-linecap="round" '
            'stroke-linejoin="round" aria-hidden="true">%s</svg>'
            % ICONS[name])



def side_section(label):
    return '<div class="side-section">%s</div>' % esc(label)


def side_link(href, icon_key, label, active=False):
    return ('<a href="%s"%s>%s<span>%s</span></a>' % (
        href, ' class="active"' if active else "", icon(icon_key),
        esc(label)))


def side_collapsible(icon_key, label, inner, open_=False, active=False):
    return ('<details class="side-collapse"%s><summary%s>%s'
            '<span>%s</span></summary><div class="side-sub">%s</div>'
            '</details>' % (
                " open" if open_ else "",
                ' class="active"' if active else "", icon(icon_key),
                esc(label), inner))


def side_sub_link(href, icon_key, label, active=False):
    return ('<a href="%s"%s>%s<span>%s</span></a>' % (
        href, ' class="active"' if active else "", icon(icon_key),
        esc(label)))


def sales_sidebar_item(lang, base, path, query, scope):
    """Bot web panel: last sidebar item, an accordion (never a link).

    Clicking it only expands مدیریت / پیکربندی / تنظیمات underneath;
    each of those expands its own items. The tree is built on every
    page so the accordion works from anywhere, not just sales pages.
    """
    en = lang == "en"
    on_sales = path.startswith(base)
    query = query or {}
    try:
        import dns_sales
        extra = dns_sales._sales_tabs(
            lang, base,
            query.get("tab", "") if on_sales else "",
            scope,
            query.get("sub", "") if on_sales else "")
    except Exception:
        extra = ""
    label = "Bot web panel" if en else "پنل تحت وب ربات"
    return side_collapsible("store", label, extra,
                            open_=on_sales, active=on_sales)

PAGE_JS = """
<script>(function(){
/* In-app confirm modal for consequential actions. The native
   confirm dialog is suppressed outright by some browsers/automation
   (returning false without asking), which silently cancelled e.g.
   deletion; every important confirmation goes through
   #confirm-modal instead. A trigger button carries
   data-confirm-body/-title/-ok; confirming submits its own form
   (CSRF field included), cancelling submits nothing. */
var pendingConfirmForm=null;
document.addEventListener('click',function(e){
  var confirmBtn=e.target.closest('[data-confirm-body]');
  if(confirmBtn){
    e.preventDefault();
    var cm=document.getElementById('confirm-modal');
    pendingConfirmForm=confirmBtn.closest('form');
    if(!cm||!pendingConfirmForm){pendingConfirmForm=null;return;}
    cm.querySelector('[data-confirm-title]').textContent=
      confirmBtn.getAttribute('data-confirm-title')||'';
    cm.querySelector('[data-confirm-text]').textContent=
      confirmBtn.getAttribute('data-confirm-body')||'';
    var okBtn=cm.querySelector('[data-confirm-ok]');
    okBtn.textContent=confirmBtn.getAttribute('data-confirm-ok')||
      okBtn.getAttribute('data-default')||'OK';
    okBtn.className='btn'+(confirmBtn.hasAttribute('data-confirm-danger')
      ?' danger-solid':'');
    document.querySelectorAll('details[open]')
      .forEach(function(d){d.removeAttribute('open')});
    cm.classList.add('open');
    var cancelBtn=cm.querySelector('[data-confirm-cancel]');
    if(cancelBtn)setTimeout(function(){cancelBtn.focus()},60);
    return;
  }
  var confirmOk=e.target.closest('[data-confirm-ok]');
  if(confirmOk){
    var okModal=confirmOk.closest('.modal');
    if(okModal)okModal.classList.remove('open');
    if(pendingConfirmForm){
      var form=pendingConfirmForm;pendingConfirmForm=null;form.submit();}
    return;
  }
  document.querySelectorAll('details.menu-wrap[open],details.profile[open]')
    .forEach(function(d){if(!d.contains(e.target))d.removeAttribute('open')});
  var opener=e.target.closest('[data-open]');
  if(opener){var m=document.getElementById(opener.getAttribute('data-open'));
    if(m){m.classList.add('open');var f=m.querySelector('input:not([type=hidden])');
      if(f)setTimeout(function(){f.focus()},60);}}
  if(e.target.classList&&e.target.classList.contains('modal')){
    e.target.classList.remove('open');pendingConfirmForm=null;}
  var closer=e.target.closest('[data-close]');
  if(closer){var mm=closer.closest('.modal');if(mm)mm.classList.remove('open');
    pendingConfirmForm=null;}
  var copy=e.target.closest('[data-copy]');
  if(copy&&navigator.clipboard){navigator.clipboard.writeText(
    copy.getAttribute('data-copy'));copy.textContent=copy.getAttribute('data-copied')||'✓';}
});
document.addEventListener('keydown',function(e){
  if(e.key==='Escape'){pendingConfirmForm=null;
    document.querySelectorAll('.modal.open')
    .forEach(function(m){m.classList.remove('open')});
    document.querySelectorAll('details[open]')
    .forEach(function(d){d.removeAttribute('open')});}});
document.addEventListener('toggle',function(e){
  var d=e.target;
  if(!d.open||!d.querySelector)return;
  var menu=d.querySelector(':scope > .menu');
  if(!menu)return;
  var r=d.getBoundingClientRect();
  menu.style.position='fixed';
  menu.style.insetInlineEnd='auto';
  var mw=menu.offsetWidth,mh=menu.offsetHeight;
  var left=document.documentElement.dir==='rtl'?r.right-mw:r.left;
  left=Math.max(8,Math.min(left,innerWidth-mw-8));
  menu.style.left=left+'px';
  var top=r.bottom+6;
  if(top+mh>innerHeight-8)top=Math.max(8,r.top-mh-6);
  menu.style.top=top+'px';
},true);
if(location.hash){var t=document.getElementById(location.hash.slice(1));
  if(t&&t.classList.contains('modal'))t.classList.add('open');}
if(new URLSearchParams(location.search).get('edit')==='1'){
  var em=document.getElementById('edit-modal');
  if(em)em.classList.add('open');}
})();</script>
"""


def modal(mid, title, inner, lang="fa"):
    close = "Close" if lang == "en" else "بستن"
    return ('<div class="modal" id="%s" role="dialog" aria-modal="true">'
            '<div class="modal-box"><div class="modal-head"><h2>%s</h2>'
            '<button class="icon-btn" type="button" data-close '
            'aria-label="%s">✕</button></div>%s</div></div>'
            % (mid, esc(title), close, inner))


def dots_menu(items):
    """items: list of html strings; '' renders a separator."""
    inner = "".join('<div class="menu-sep"></div>' if not item else item
                    for item in items)
    return ('<details class="menu-wrap"><summary class="icon-btn" '
            'aria-label="⋮">⋮</summary><div class="menu">%s</div></details>'
            % inner)


def menu_link(href, label, danger=False, extra=""):
    return ('<a class="menu-item%s" href="%s"%s>%s</a>'
            % (" danger" if danger else "", esc(href), extra, esc(label)))


def confirm_attrs(body, title="", ok_label="", danger=False):
    """Attributes that route a submit button through the in-app
    confirm modal (see PAGE_JS) instead of the native confirm dialog."""
    return (' data-confirm-body="%s" data-confirm-title="%s"'
            ' data-confirm-ok="%s"%s'
            % (esc(body), esc(title), esc(ok_label),
               " data-confirm-danger" if danger else ""))


def confirm_modal_html(lang):
    """The single shared confirm modal, rendered on every authed page."""
    en = lang == "en"
    return ('<div class="modal" id="confirm-modal" role="alertdialog" '
            'aria-modal="true" aria-labelledby="confirm-modal-title" '
            'aria-describedby="confirm-modal-text">'
            '<div class="modal-box"><div class="modal-head">'
            '<h2 id="confirm-modal-title" data-confirm-title></h2>'
            '<button class="icon-btn" type="button" data-close '
            'aria-label="%s">✕</button></div>'
            '<p class="confirm-body" id="confirm-modal-text" '
            'data-confirm-text></p>'
            '<div class="form-foot">'
            '<button class="btn ghost" type="button" data-close '
            'data-confirm-cancel>%s</button>'
            '<button class="btn danger-solid" type="button" '
            'data-confirm-ok data-default="%s">%s</button>'
            '</div></div></div>'
            % ("Close" if en else "بستن",
               "Cancel" if en else "انصراف",
               "Confirm" if en else "تأیید",
               "Confirm" if en else "تأیید"))


def menu_action(csrf, action_url, label, danger=False, confirm="",
                confirm_title="", confirm_ok=""):
    attrs = confirm_attrs(confirm, confirm_title or label,
                          confirm_ok or label, danger) if confirm else ""
    return ('<form method="post" action="%s">%s'
            '<button class="menu-item%s" type="submit"%s>%s</button></form>'
            % (esc(action_url), csrf_field(csrf),
               " danger" if danger else "", attrs, esc(label)))


DEFAULT_LOGO_URL = "/assets/rambod-panel.svg"


def master_logo_url(req):
    """Custom master logo (data URL) or the built-in host logo."""
    return getattr(req, "master_logo", "") or DEFAULT_LOGO_URL


def page(req, title, body, authed=False, csrf=""):
    neon = normalize_neon_color(getattr(req, "neon", "")) or DEFAULT_NEON
    lang = getattr(req, "lang", "en")
    if lang not in LANGS:
        lang = "en"
    direction = "rtl" if lang == "fa" else "ltr"
    title_text = translate_ui(title, lang)
    body = translate_ui(body, lang)
    head = ('<!DOCTYPE html><html lang="%s" dir="%s"><head>'
            '<meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<link rel="preload" href="/assets/vazirmatn-var.woff2" as="font" type="font/woff2" crossorigin>'
            '<title>%s — RMD PANEL</title>'
            '<link rel="icon" href="%s">'
            '<style>:root{--neon:%s}%s</style></head>'
            % (lang, direction, esc(title_text),
               esc(master_logo_url(req)), neon, CSS))
    lang_switch = ('<span class="lang-switch">'
                   '<a href="/lang/en"%s>EN</a> · '
                   '<a href="/lang/fa"%s>FA</a></span>'
                   % (' class="on"' if lang == "en" else "",
                      ' class="on"' if lang == "fa" else ""))
    if not authed:
        return (head + '<body><div class="topbar" style="border:0">'
                '<span class="top-actions">%s</span></div>'
                '<main class="narrow">%s</main>%s</body></html>'
                % (lang_switch, body, PAGE_JS)).encode("utf-8")
    path = getattr(req, "path", "")
    active = {
        "dashboard": path in ("/admin", "/admin/dashboard"),
        "users": path.startswith("/admin/users"),
        "resellers": path.startswith("/admin/resellers"),
        "orders": path.startswith("/admin/orders"),
        "sales": path.startswith("/admin/sales"),
        "nodes": path.startswith("/admin/nodes"),
        "settings": path.startswith(("/admin/settings", "/admin/system",
                                     "/admin/bot", "/admin/backup",
                                     "/admin/export")),
    }
    en = lang == "en"
    sales_item = sales_sidebar_item(
        lang, "/admin/sales", path, getattr(req, "query", {}), "main")
    tab = (getattr(req, "query", {}) or {}).get("tab", "general")
    settings_sub = "".join(
        side_sub_link("/admin/settings?tab=" + key, icon_key, label,
                      active["settings"] and tab == key)
        for key, icon_key, label in (
            ("general", "general", t(lang, "general")),
            ("bot", "bot", "Sales bot" if en else "ربات فروش"),
            ("backup", "backup", t(lang, "backup")),
            ("appearance", "appearance", t(lang, "appearance")),
            ("update", "update", "Update" if en else "آپدیت"),
            ("advanced", "api",
             "Advanced" if en else "پیشرفته")))
    links = (
        side_section("Main menu" if en else "منوی اصلی")
        + side_link("/admin/dashboard", "dashboard",
                    t(lang, "dashboard"), active["dashboard"])
        + side_section("Management" if en else "مدیریت")
        + side_link("/admin/nodes", "nodes", t(lang, "nodes"),
                    active["nodes"])
        + side_link("/admin/users", "users", t(lang, "users"),
                    active["users"])
        + side_link("/admin/resellers", "resellers",
                    t(lang, "resellers"), active["resellers"])
        + side_section("Configuration" if en else "پیکربندی")
        + side_collapsible("settings", t(lang, "settings"),
                           settings_sub, open_=active["settings"],
                           active=active["settings"])
        + side_collapsible(
            "theme",
            "Subscription themes" if en else "تم‌های اشتراک",
            side_sub_link(
                "/admin/themes?tab=builtin", "theme",
                "Exclusive templates" if en else "تمپلیت‌های اختصاصی",
                path.startswith("/admin/themes")
                and tab == "builtin")
            + side_sub_link(
                "/admin/themes?tab=import", "import",
                "Import template" if en else "وارد کردن تم",
                path.startswith("/admin/themes")
                and tab == "import"),
            open_=path.startswith("/admin/themes"),
            active=path.startswith("/admin/themes"))
        + sales_item)
    username = getattr(req, "admin_name", "") or "admin"
    search_ph = ("Search users…" if lang == "en"
                 else "جست‌وجوی کاربران…")
    shell = (
        '<body><div class="shell">'
        '<input class="nav-toggle" type="checkbox" id="nav-toggle">'
        '<label class="scrim" for="nav-toggle" aria-hidden="true"></label>'
        '<aside class="sidebar">'
        '<a class="side-brand" href="/admin/dashboard">'
        '<img src="%s" alt="RMD PANEL" '
        'onerror="this.style.display=\'none\'">'
        '<span><span class="name">RMD PANEL</span><br>'
        '<span class="sub">%s</span></span>'
        '<span class="chev">⌄</span></a>'
        '<nav class="side-nav">%s</nav>'
        '<div class="side-foot">'
        '<img src="%s" alt="RMD PANEL" '
        'onerror="this.style.display=\'none\'">'
        '<span>Version</span><span class="ver">%s</span></div>'
        '</aside>'
        '<div class="main-wrap">'
        '<div class="topbar">'
        '<label class="hamburger" for="nav-toggle" aria-label="Menu">☰</label>'
        '<form class="top-search" method="get" action="/admin/users">%s'
        '<input type="text" name="q" placeholder="%s" aria-label="%s">'
        '</form>'
        '<div class="top-actions">%s'
        '<details class="profile"><summary>'
        '<span class="avatar">%s</span>'
        '<span class="who"><b>%s</b><span>%s</span></span></summary>'
        '<div class="menu">%s'
        '<form method="post" action="/logout">%s'
        '<button class="menu-item" type="submit">%s</button></form>'
        '</div></details></div></div>'
        '<main>%s</main></div></div>%s%s</body></html>'
        % (esc(master_logo_url(req)), t(lang, "master_panel"),
           links, esc(master_logo_url(req)), PANEL_VERSION,
           icon("search"), search_ph, search_ph, lang_switch,
           esc(username[:1].upper()), esc(username),
           t(lang, "master_panel"),
           menu_link("/admin/settings", t(lang, "settings")),
           csrf_field(csrf), t(lang, "logout"), body,
           confirm_modal_html(lang), PAGE_JS))
    return (head + shell).encode("utf-8")

def alert_html(kind, text):
    return '<div class="alert %s">%s</div>' % (kind, esc(text))


def csrf_field(csrf):
    return '<input type="hidden" name="csrf" value="%s">' % esc(csrf)


def settings_tabs(lang, active):
    # Faoxima pattern: no top tabs. Sections live as an accordion
    # under "Settings" in the sidebar; the page only shows its title.
    labels = {"general": t(lang, "general"),
              "bot": "Sales bot" if lang == "en" else "ربات فروش",
              "backup": t(lang, "backup"),
              "appearance": t(lang, "appearance"),
              "update": "Update" if lang == "en" else "آپدیت",
              "advanced": "API & advanced" if lang == "en"
              else "پیشرفته"}
    return ('<div class="page-head"><div><h1>%s</h1>'
            '<div class="sub">%s</div></div></div>'
            % (esc(labels.get(active, t(lang, "settings"))),
               t(lang, "settings")))






def plan_options(selected, lang="fa"):
    return "".join(
        '<option value="%s"%s>%s (%s)</option>' % (
            plan, " selected" if selected == plan else "",
            plan_label(plan, lang), plan)
        for plan in PLANS)


def allowed_plans_checkboxes(selected, lang="fa", name="allowed_plans"):
    allowed = normalize_allowed_plans(selected, allow_empty=True)
    boxes = "".join(
        '<label class="switch"><input type="checkbox" name="%s" '
        'value="%s"%s><span>%s</span></label>'
        % (name, plan, " checked" if plan in allowed else "",
           plan_label(plan, lang))
        for plan in PLANS)
    label = "Allowed plans" if lang == "en" else "پلن‌های مجاز"
    return ('<div><label>%s</label>'
            '<input type="hidden" name="%s_present" value="1">'
            '<div class="switches">%s</div></div>'
            % (label, name, boxes))














# --------------------------------------------------------------------------
# HTTP layer
# --------------------------------------------------------------------------

STATUS_LINES = {
    200: "200 OK", 201: "201 Created", 302: "302 Found", 400: "400 Bad Request",
    401: "401 Unauthorized", 403: "403 Forbidden", 404: "404 Not Found",
    405: "405 Method Not Allowed", 409: "409 Conflict",
    410: "410 Gone", 429: "429 Too Many Requests",
    502: "502 Bad Gateway",
    503: "503 Service Unavailable",
}


class Request:
    def __init__(self, app, environ):
        self.app = app
        self.environ = environ
        self.method = environ.get("REQUEST_METHOD", "GET").upper()
        self.path = environ.get("PATH_INFO", "/") or "/"
        raw_host = (environ.get("HTTP_HOST")
                    or environ.get("SERVER_NAME") or "")
        self.host = raw_host.strip().lower().split(":")[0].rstrip(".")
        self.query = {k: v[0] for k, v in parse_qs(
            environ.get("QUERY_STRING", "")).items()}
        self.ip = environ.get("REMOTE_ADDR", "") or ""
        forwarded = environ.get("HTTP_X_FORWARDED_FOR", "").split(",")[0].strip()
        if forwarded and valid_ip(forwarded):
            trust = str(app.cfg.get("trust_x_forwarded_for") or "")
            peer_private = False
            try:
                peer = ipaddress.ip_address(self.ip)
                peer_private = bool(peer.is_loopback or peer.is_private
                                    or peer.is_link_local)
            except Exception:
                peer_private = False
            if trust == "1" or (trust != "0" and peer_private):
                self.ip = normalize_ip(forwarded)
        self.scheme = environ.get("wsgi.url_scheme", "http")
        self.authorization = environ.get("HTTP_AUTHORIZATION", "") or ""
        self.neon = DEFAULT_NEON
        self.lang = "en"
        self.referer = environ.get("HTTP_REFERER", "")
        self._session_refreshed = False
        cookie = SimpleCookie()
        try:
            cookie.load(environ.get("HTTP_COOKIE", ""))
        except Exception:
            pass
        self.cookies = {k: m.value for k, m in cookie.items()}
        self.new_cookies = []
        self.form = {}
        self.form_multi = {}
        self.json_body = None
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except (TypeError, ValueError):
            length = 0
        length = max(0, min(length, 16 * 1024 * 1024))
        raw = environ["wsgi.input"].read(length) if length > 0 else b""
        self.raw_body = raw
        ctype = environ.get("CONTENT_TYPE", "")
        if self.method in ("POST", "PUT", "PATCH") \
                and "application/json" in ctype:
            try:
                self.json_body = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                self.json_body = None
        elif self.method in ("POST", "PUT", "PATCH"):
            parsed = parse_qs(raw.decode("utf-8", "replace"))
            self.form = {k: v[0] for k, v in parsed.items()}
            self.form_multi = parsed

    def cookie_secure(self):
        setting = str(self.app.cfg.get("cookie_secure") or "")
        if setting == "1":
            return True
        if setting == "0":
            return False
        return self.scheme == "https"

    def set_cookie(self, name, value, max_age=None, http_only=True):
        parts = ["%s=%s" % (name, value), "Path=/", "SameSite=Lax"]
        if http_only:
            parts.append("HttpOnly")
        if self.cookie_secure():
            parts.append("Secure")
        if max_age is not None:
            parts.append("Max-Age=%d" % max_age)
        self.new_cookies.append("; ".join(parts))

    def csrf_token(self):
        token = self.cookies.get("wpd_csrf", "")
        if not token:
            token = secrets.token_urlsafe(32)
            self.cookies["wpd_csrf"] = token
            self.set_cookie("wpd_csrf", token,
                            max_age=DEFAULT_SESSION_DAYS * 86400)
        return token

    def csrf_ok(self):
        sent = self.form.get("csrf", "")
        expected = self.cookies.get("wpd_csrf", "")
        return bool(sent) and bool(expected) and hmac.compare_digest(
            sent, expected)


def respond(req, status, body, content_type="text/html; charset=utf-8",
            extra_headers=None, embeddable=False, telegram=False):
    # embeddable=True only for same-origin theme preview iframes.
    headers = [("Content-Type", content_type),
               ("Content-Length", str(len(body))),
               ("X-Content-Type-Options", "nosniff"),
               ("Referrer-Policy", "no-referrer"),
               ("X-Frame-Options",
                "SAMEORIGIN" if embeddable else "DENY"),
               ("Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'%s; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "font-src 'self'; connect-src 'self'; "
                "frame-ancestors %s; base-uri 'none'; "
                "form-action 'self'"
                % (" https://telegram.org" if telegram else "",
                   "'self' https://web.telegram.org" if telegram
                   else "'self'" if embeddable else "'none'")),
               ("Permissions-Policy",
                "camera=(), microphone=(), geolocation=()")]
    if not extra_headers or not any(
            name.lower() == "cache-control" for name, _ in extra_headers):
        headers.append(("Cache-Control", "no-store"))
    if extra_headers:
        headers.extend(extra_headers)
    for cookie in req.new_cookies:
        headers.append(("Set-Cookie", cookie))
    return STATUS_LINES[status], headers, body


def redirect(req, location):
    return respond(req, 302, b"", extra_headers=[("Location", location)])


def json_respond(req, status, obj):
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    return respond(req, status, body, "application/json; charset=utf-8")


# --------------------------------------------------------------------------
# panel admins / roles / advanced-settings helpers (1.0.32)
# --------------------------------------------------------------------------

PANEL_ROLES = ("admin", "operator", "viewer")


def session_idle_minutes(conn):
    return get_int_setting(conn, "session_idle_minutes", 0, 0, 10080)


def current_admin(app, req, conn):
    """{'username','role','primary'} for the session cookie, or None.

    The primary admin (legacy sessions with no username, or the
    configured admin username) is always role admin. A sub-admin's
    role/enabled state is read fresh from panel_admins on every
    request, so a role change or disable applies immediately. The
    optional idle timeout (session_idle_minutes, 0 = off) is enforced
    against sessions.last_seen, which is refreshed on activity.
    """
    token = req.cookies.get("wpd_session", "")
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    row = conn.execute(
        "SELECT * FROM sessions WHERE token_hash=?",
        (token_hash,)).fetchone()
    if not row or int(row["expires_at"]) <= app.now():
        return None
    now = app.now()
    idle = session_idle_minutes(conn)
    last_seen = row["last_seen"] if "last_seen" in row.keys() else None
    if idle and last_seen and now - int(last_seen) > idle * 60:
        conn.execute("DELETE FROM sessions WHERE token_hash=?",
                     (token_hash,))
        conn.commit()
        return None
    username = (row["username"] or "") if "username" in row.keys()         else ""
    primary_name = app.admin_username(conn)
    if not username or username.lower() == primary_name.lower():
        identity = {"username": primary_name, "role": "admin",
                    "primary": True}
    else:
        sub = conn.execute(
            "SELECT * FROM panel_admins WHERE username=? COLLATE "
            "NOCASE", (username,)).fetchone()
        if sub is None or not sub["enabled"]:
            conn.execute("DELETE FROM sessions WHERE token_hash=?",
                         (token_hash,))
            conn.commit()
            return None
        role = sub["role"] if sub["role"] in PANEL_ROLES else "viewer"
        identity = {"username": sub["username"], "role": role,
                    "primary": False}
    if not getattr(req, "_session_refreshed", False):
        ttl = session_ttl_seconds(conn)
        slide = int(row["expires_at"]) - now < ttl // 2
        touch = idle > 0 or not last_seen or now - int(last_seen) >= 60
        if slide or touch:
            conn.execute(
                "UPDATE sessions SET expires_at=?,last_seen=? "
                "WHERE token_hash=?",
                (now + ttl if slide else int(row["expires_at"]),
                 now, token_hash))
            conn.commit()
            if slide:
                req.set_cookie("wpd_session", token, max_age=ttl)
        req._session_refreshed = True
    req.admin_name = identity["username"]
    req.admin_role = identity["role"]
    req.admin_primary = bool(identity.get("primary"))
    return identity


def admin_role_forbidden(role, path, method):
    """Role matrix for /admin/* (primary admin passes everything).

    viewer: read-only -- every POST is refused, and secret-bearing
    downloads/exports/update are refused even on GET.
    operator: day-to-day management, but no settings, backup,
    update, API key or admin management.
    """
    if role == "admin":
        return False
    if role == "viewer":
        if method == "POST":
            return True
        return path.startswith(("/admin/backup/", "/admin/export/",
                                "/admin/update"))
    if role == "operator":
        return path.startswith((
            "/admin/settings", "/admin/system", "/admin/update",
            "/admin/backup/", "/admin/export/", "/admin/advanced/",
            "/admin/bot"))
    return True


def ensure_api_key(app, conn):
    """The master REST API key (hash + encrypted copy), created once."""
    stored_hash = get_setting(conn, "api_key_hash", "")
    stored_enc = get_setting(conn, "api_key_enc", "")
    if stored_hash and stored_enc:
        key = decrypt_secret(app, stored_enc)
        if key:
            return key
    return regenerate_api_key(app, conn)


def regenerate_api_key(app, conn):
    key = "rmd_api_" + secrets.token_urlsafe(32)
    set_setting(conn, "api_key_hash",
                hashlib.sha256(key.encode()).hexdigest())
    set_setting(conn, "api_key_enc", encrypt_secret(app, key))
    conn.commit()
    return key


def api_key_ok(conn, supplied):
    stored = get_setting(conn, "api_key_hash", "")
    if not stored or not supplied:
        return False
    digest = hashlib.sha256(supplied.strip().encode()).hexdigest()
    return hmac.compare_digest(digest, stored)


def parse_domain_list(raw, limit=1000):
    """(domains, error): newline/comma domains, *.wildcards allowed."""
    out, seen = [], set()
    for part in re.split(r"[\s,;]+", str(raw or "")):
        item = part.strip().lower().rstrip(".")
        if not item:
            continue
        bare = item[2:] if item.startswith("*.") else item
        if not valid_domain(bare):
            return None, item
        if item not in seen:
            seen.add(item)
            out.append(item)
        if len(out) > limit:
            return None, item
    return out, ""


def access_policy(conn):
    """Custom domain rules + allow_all + rate limit + upstreams."""
    blocked, _ = parse_domain_list(
        get_setting(conn, "custom_blocked_domains", ""))
    direct, _ = parse_domain_list(
        get_setting(conn, "custom_direct_domains", ""))
    upstreams, _ = parse_upstream_list(
        get_setting(conn, "node_upstreams", ""))
    return {
        "custom_blocked": blocked or [],
        "custom_direct": direct or [],
        "allow_all": get_bool_setting(conn, "access_allow_all", False),
        "rate_limit_qps": get_int_setting(
            conn, "rate_limit_qps", 0, 0, 100000),
        "upstreams": upstreams or [],
    }


def parse_upstream_list(raw, limit=8):
    """(upstreams, error): public-IP DNS upstreams, port 53 only.

    The node applies these per tenant with its own pool, so one
    panel can never move another panel's traffic; restricting to
    public IPs on port 53 keeps a panel setting from turning the
    node into an internal-network probe.
    """
    out, seen = [], set()
    for part in re.split(r"[\s,;]+", str(raw or "")):
        item = part.strip()
        if not item:
            continue
        host, sep, port = item.rpartition(":")
        if sep and port.isdigit():
            if int(port) != 53:
                return None, item
        else:
            host = item
        host = host.strip("[]")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return None, item
        if not ip.is_global:
            return None, item
        value = "%s:53" % ip.compressed if ip.version == 4 \
            else "[%s]:53" % ip.compressed
        if value not in seen:
            seen.add(value)
            out.append(value)
        if len(out) > limit:
            return None, item
    return out, ""


def master_branding(conn):
    return {
        "slogan": get_setting(conn, "master_slogan", ""),
        "logo": get_setting(conn, "master_logo_data", ""),
    }


def sub_portal_settings(conn):
    return {
        "enabled": get_bool_setting(conn, "sub_portal_enabled", True),
        "title": get_setting(conn, "sub_portal_title", ""),
    }


def gateway_stats(gateway):
    try:
        data = json.loads(gateway["stats_json"] or "{}")
    except Exception:
        data = {}
    return data if isinstance(data, dict) else {}



def is_authed(app, req, conn):
    """Persistent session with optional idle timeout (see
    current_admin). The cookie/row live for the configured
    session_days (default a year) and slide forward on activity."""
    return current_admin(app, req, conn) is not None


def login_page(req, error="", status=200, totp_required=False, conn=None):
    lang = getattr(req, "lang", "en")
    msg = req.query.get("msg", "")
    branding = master_branding(conn) if conn is not None else {}
    logo_src = branding.get("logo") or DEFAULT_LOGO_URL
    slogan = branding.get("slogan") or ""
    body = ('<div class="brand-hero">'
            '<img src="%s" alt="RMD PANEL" '
            'onerror="this.style.display=\'none\'"></div>'
            '<div class="card"><h1>%s</h1>'
            '<p class="muted">RMD PANEL — %s</p>%s%s'
            '<form method="post" action="/login">%s'
            '<label>%s</label>'
            '<input type="text" name="username" dir="ltr" required '
            'autofocus autocomplete="username">'
            '<label>%s</label>'
            '<input type="password" name="password" required '
            'autocomplete="current-password">%s'
            '<div class="form-foot"><button class="btn block" '
            'type="submit">%s</button></div></form></div>'
            % (esc(logo_src), t(lang, "login_title"),
               "Only the admin has access." if lang == "en"
               else "فقط مدیر دسترسی دارد.",
               ('<p class="muted">%s</p>' % esc(slogan))
               if slogan else "",
               alert_html("err", error) if error else "",
               csrf_field(req.csrf_token()),
               t(lang, "username"), t(lang, "password"),
               ('<label>%s</label><input type="text" name="totp_code" '
                'dir="ltr" inputmode="numeric" autocomplete="one-time-code">'
                % t(lang, "totp_code")) if totp_required else "",
               t(lang, "login")))
    if msg in MSG_FA:
        body = alert_html("ok", msg_text(req, msg)) + body
    return respond(req, status, page(req, t(lang, "login"), body))


def setup_page(req, error="", status=200):
    lang = getattr(req, "lang", "en")
    body = ('<div class="brand-hero">'
            '<img src="%s" alt="RMD PANEL" '
            'onerror="this.style.display=\'none\'"></div>'
            '<div class="card">'
            '<h1>%s</h1>'
            '<p class="muted">%s</p>%s'
            '<form method="post" action="/setup">%s'
            '<label>%s</label>'
            '<input type="password" name="setup_token" required>'
            '<label>%s</label>'
            '<input type="text" name="username" dir="ltr" value="admin" '
            'required autocomplete="username">'
            '<label>%s</label>'
            '<input type="password" name="password" required>'
            '<label>%s</label>'
            '<input type="password" name="password2" required>'
            '<button class="btn" type="submit">%s</button>'
            '</form></div>'
            % (esc(master_logo_url(req)),
               "Master panel initial setup" if lang == "en"
               else "راه‌اندازی اولیه پنل مستر",
               ("No login is set yet. Enter the setup token "
                "(RMD_SETUP_TOKEN), a username and a strong password."
                if lang == "en" else
                "هنوز ورودی ثبت نشده است. توکن راه‌اندازی "
                "(RMD_SETUP_TOKEN)، نام کاربری و یک رمز قوی وارد کنید."),
               alert_html("err", error) if error else "",
               csrf_field(req.csrf_token()),
               "Setup token" if lang == "en" else "توکن راه‌اندازی",
               t(lang, "username"),
               "Master password (at least 10 characters)"
               if lang == "en" else "رمز پنل مستر (حداقل ۱۰ نویسه)",
               "Repeat password" if lang == "en" else "تکرار رمز",
               "Save login" if lang == "en" else "ثبت ورود"))
    return respond(req, status, page(
        req, "Setup" if lang == "en" else "راه‌اندازی", body))


def totp_enabled(conn):
    """Master 2FA is in force only when the primary admin enrolled
    and confirmed it (setup -> enable with a valid code)."""
    return get_setting(conn, "totp_enabled", "") == "1" and bool(
        get_setting(conn, "totp_secret_enc", ""))


def handle_login(app, req, conn):
    lang = getattr(req, "lang", "en")
    stored = app.admin_password_hash(conn)
    if not stored:
        if req.method == "GET":
            return redirect(req, "/setup")
        return respond(req, 403, page(req, t(lang, "login"), alert_html(
            "err", "The master login is not set yet." if lang == "en"
            else "هنوز ورود پنل مستر تنظیم نشده است.")))
    if req.method == "GET":
        if is_authed(app, req, conn):
            return redirect(req, "/admin/dashboard")
        return login_page(req, totp_required=totp_enabled(conn), conn=conn)
    if not req.csrf_ok():
        return login_page(req, "Invalid request (CSRF)." if lang == "en"
                          else "درخواست نامعتبر است (CSRF).", 403,
                          totp_required=totp_enabled(conn), conn=conn)
    login_subject = hashlib.sha256(
        ("login:" + (req.form.get("username", "") or "").strip().lower())
        .encode()).hexdigest()
    # The lockout limits the admin configured in Settings govern
    # sign-in (max failures / counting window / lock duration),
    # per IP and per username alike.
    if app.lockout_retry_after(conn, [("login", req.ip, ""),
                                      ("login", req.ip,
                                       login_subject)]):
        return login_page(req, "Too many failed attempts; try again later."
                          if lang == "en" else
                          "تلاش‌های ناموفق زیاد است؛ کمی بعد دوباره "
                          "تلاش کنید.", 429,
                          totp_required=totp_enabled(conn), conn=conn)
    username = (req.form.get("username", "") or "").strip()
    password = req.form.get("password", "")
    # Primary admin first (always role admin), then an enabled
    # sub-admin from panel_admins with its stored role.
    identity = None
    if hmac.compare_digest(username.lower(),
                           app.admin_username(conn).lower()) \
            and check_password(password, stored):
        identity = (app.admin_username(conn), "admin")
    else:
        sub = conn.execute(
            "SELECT * FROM panel_admins WHERE username=? COLLATE "
            "NOCASE", (username,)).fetchone()
        if sub is not None and sub["enabled"] and check_password(
                password, sub["password_hash"]):
            role = sub["role"] if sub["role"] in PANEL_ROLES \
                else "viewer"
            identity = (sub["username"], role)
    if identity is None:
        app.record_attempt(conn, "login", req.ip, False,
                           subject=login_subject)
        conn.commit()
        return login_page(req, "Wrong username or password."
                          if lang == "en" else
                          "نام کاربری یا رمز عبور اشتباه است.", 401,
                          totp_required=totp_enabled(conn), conn=conn)
    if totp_enabled(conn) and identity[1] == "admin" and \
            username.lower() == app.admin_username(conn).lower():
        secret = decrypt_secret(
            app, get_setting(conn, "totp_secret_enc", "")) or ""
        counter = verify_totp(secret, req.form.get("totp_code", ""),
                              app.now())
        last_used = get_setting(conn, "totp_last_counter", "")
        if counter is None or (last_used.isdigit()
                               and counter <= int(last_used)):
            app.record_attempt(conn, "login", req.ip, False)
            conn.commit()
            return login_page(req, "Wrong two-factor code."
                              if lang == "en" else
                              "کد ورود دومرحله‌ای اشتباه است.", 401,
                              totp_required=True, conn=conn)
        set_setting(conn, "totp_last_counter", counter)
    app.record_attempt(conn, "login", req.ip, True)
    # A successful sign-in clears the failure streak, so earlier
    # typos cannot combine with one later mistake into a lockout.
    app.clear_attempts(conn, [("login", req.ip, ""),
                              ("login", req.ip, login_subject)])
    token = secrets.token_urlsafe(32)
    ttl = session_ttl_seconds(conn)
    conn.execute(
        "INSERT INTO sessions(token_hash,created_at,expires_at,"
        "username,role,last_seen) VALUES(?,?,?,?,?,?)",
        (hashlib.sha256(token.encode()).hexdigest(), app.now(),
         app.now() + ttl, identity[0], identity[1], app.now()))
    conn.execute("DELETE FROM sessions WHERE expires_at<?", (app.now(),))
    conn.commit()
    req.set_cookie("wpd_session", token, max_age=ttl)
    csrf = secrets.token_urlsafe(32)
    req.cookies["wpd_csrf"] = csrf
    req.set_cookie("wpd_csrf", csrf, max_age=ttl)
    return redirect(req, "/admin/dashboard")


def handle_setup(app, req, conn):
    lang = getattr(req, "lang", "en")
    if app.admin_password_hash(conn):
        return redirect(req, "/login")
    if not app.cfg.get("setup_token"):
        body = ('<div class="card"><h1>%s</h1>' % (
            "Master panel initial setup" if lang == "en"
            else "راه‌اندازی اولیه پنل مستر")
            + alert_html("warn",
                         "RMD_SETUP_TOKEN is not set; set it in the "
                         "app settings on the host and refresh."
                         if lang == "en" else
                         "متغیر RMD_SETUP_TOKEN تنظیم نشده است؛ آن را "
                         "در تنظیمات برنامه روی هاست بگذارید و صفحه را "
                         "تازه کنید.")
            + '</div>')
        return respond(req, 403, page(
            req, "Setup" if lang == "en" else "راه‌اندازی", body))
    if req.method == "GET":
        return setup_page(req)
    if not req.csrf_ok():
        return setup_page(req, "Invalid request (CSRF)." if lang == "en"
                          else "درخواست نامعتبر است (CSRF).", 403)
    if app.lockout_retry_after(conn, [("login", req.ip, "")]):
        return setup_page(req, "Too many failed attempts."
                          if lang == "en" else
                          "تلاش‌های ناموفق زیاد است.", 429)
    if not hmac.compare_digest(req.form.get("setup_token", ""),
                               app.cfg["setup_token"]):
        app.record_attempt(conn, "login", req.ip, False)
        conn.commit()
        return setup_page(req, "Wrong setup token." if lang == "en"
                          else "توکن راه‌اندازی اشتباه است.", 403)
    username = (req.form.get("username", "") or "").strip() or "admin"
    if not re.match(r"^[A-Za-z0-9_.\-]{2,64}$", username):
        return setup_page(req, "Username must be 2-64 letters/digits/._-."
                          if lang == "en" else
                          "نام کاربری باید ۲ تا ۶۴ نویسهٔ حرف/عدد/._- "
                          "باشد.", 400)
    password = req.form.get("password", "")
    if len(password) < 10:
        return setup_page(req, "Password must be at least 10 characters."
                          if lang == "en" else
                          "رمز باید حداقل ۱۰ نویسه باشد.", 400)
    if password != req.form.get("password2", ""):
        return setup_page(req, "Passwords do not match." if lang == "en"
                          else "تکرار رمز یکسان نیست.", 400)
    set_setting(conn, "admin_username", username)
    set_setting(conn, "admin_password_hash", hash_password(password))
    conn.commit()
    return redirect(req, "/login?msg=setup_done")


# --------------------------------------------------------------------------
# master panel: resellers
# --------------------------------------------------------------------------




















# --------------------------------------------------------------------------
# master panel: orders (works even while the sales bot is off)
# --------------------------------------------------------------------------






# --------------------------------------------------------------------------
# master panel: sales-bot settings + neon colour + system
# --------------------------------------------------------------------------

# --- sale-package cards: the one pricing editor -------------------------
# Every price lives in exactly one card here. The card title and the
# buyer preview are computed from the same fields the bot sells from,
# so what is previewed is what the buyer sees in Telegram.

def _fmt_toman(value):
    return format(int(value or 0), ",")


def offer_card_title(offer, lang="fa"):
    en = lang == "en"
    plans = " + ".join(plan_label(p, lang) for p in offer["plans"]) \
        or ("No plan" if en else "بدون پلن")
    cap = offer["max_clients"]
    cap_text = ("cap %d clients" % cap if en else
                "سقف %d مشتری" % cap) if cap else \
        ("unlimited cap" if en else "سقف نامحدود")
    price = ("%s Toman" % _fmt_toman(offer["price"]) if en else
             "%s تومان" % _fmt_toman(offer["price"])) \
        if offer["price"] else ("no price" if en else "بدون قیمت")
    return " • ".join([plans, duration_text(
        offer["duration_months"], offer["duration_days"], lang),
        cap_text, price])


def offer_buyer_preview(offer, lang="fa"):
    """The exact buyer-facing lines for this card (bot wording)."""
    en = lang == "en"
    label = (offer.get("label_en") if en else offer.get("label_fa")) \
        or " + ".join(plan_label(p, lang) for p in offer["plans"])
    duration = duration_text(offer["duration_months"],
                             offer["duration_days"], lang)
    price = ("%s Toman" % _fmt_toman(offer["price"]) if en else
             "%s تومان" % _fmt_toman(offer["price"]))
    cap = offer["max_clients"]
    cap_value = str(cap) if cap else ("unlimited" if en else "نامحدود")
    cap_label = "Client cap" if en else "سقف مشتری"
    return {
        "chosen": "%s • %s • %s: %s" % (label, duration, cap_label,
                                         cap_value),
        "duration_button": "%s — %s %s" % (
            duration, "From" if en else "شروع از", price),
        "cap_button": "%s: %s — %s" % (cap_label, cap_value, price),
    }


def offer_card_html(index, offer, lang="fa"):
    en = lang == "en"
    preview = offer_buyer_preview(offer, lang)
    plan_chips = "".join(
        '<label class="switch offer-chip">'
        '<input type="checkbox" data-f="plans" name="offer_%d_plans" '
        'value="%s"%s><span>%s</span></label>'
        % (index, plan, " checked" if plan in offer["plans"] else "",
           plan_label(plan, lang))
        for plan in PLANS)
    quick = "".join(
        '<button class="btn ghost small offer-quick" type="button" '
        'data-months="%d">%d %s</button>'
        % (m, m, "mo" if en else "ماه") for m in (1, 3, 6, 12))
    cap_unlimited = not offer["max_clients"]
    vol_unlimited = not offer["volume_gb"]
    return (
        '<section class="offer-card" data-offer-card>'
        '<div class="offer-head"><b class="offer-title">%s</b>'
        '<label class="offer-enabled"><input type="checkbox" '
        'data-f="enabled" name="offer_%d_enabled"%s>'
        '<span class="offer-switch" aria-hidden="true"></span>%s</label>'
        '</div>'
        '<input type="hidden" data-f="id" name="offer_%d_id" value="%s">'
        '<div class="offer-field"><span class="offer-label">%s</span>'
        '<div class="switches">%s</div></div>'
        '<div class="offer-field"><span class="offer-label">%s</span>'
        '<div class="offer-quick-row">%s</div>'
        '<div class="offer-pair">'
        '<label>%s<input type="number" data-f="months" '
        'name="offer_%d_months" min="0" max="120" inputmode="numeric" '
        'value="%d"></label>'
        '<label>%s<input type="number" data-f="days" '
        'name="offer_%d_days" min="0" max="3650" inputmode="numeric" '
        'value="%d"></label></div></div>'
        '<div class="offer-grid">'
        '<div class="offer-field"><span class="offer-label">%s</span>'
        '<label class="check offer-unlimited"><input type="checkbox" '
        'data-f="cap_unlimited"%s> %s</label>'
        '<input type="number" data-f="max_clients" '
        'name="offer_%d_max_clients" min="0" max="1000000" '
        'inputmode="numeric" value="%d"%s></div>'
        '<div class="offer-field"><span class="offer-label">%s</span>'
        '<label class="check offer-unlimited"><input type="checkbox" '
        'data-f="vol_unlimited"%s> %s</label>'
        '<input type="number" data-f="volume_gb" '
        'name="offer_%d_volume_gb" min="0" step="any" '
        'inputmode="decimal" value="%s"%s></div>'
        '<div class="offer-field offer-price-field">'
        '<span class="offer-label">%s</span>'
        '<input type="text" data-f="price" name="offer_%d_price" '
        'inputmode="numeric" dir="ltr" style="text-align:left" '
        'value="%s" placeholder="300,000"></div>'
        '</div>'
        '<details class="offer-labels"><summary>%s</summary>'
        '<div class="offer-pair">'
        '<label>%s<input type="text" data-f="label_fa" '
        'name="offer_%d_label_fa" value="%s" placeholder="%s"></label>'
        '<label>%s<input type="text" data-f="label_en" dir="ltr" '
        'name="offer_%d_label_en" value="%s" placeholder="%s"></label>'
        '</div></details>'
        '<div class="offer-preview"><span class="offer-label">%s</span>'
        '<div class="offer-preview-chosen">%s</div>'
        '<div class="offer-preview-btn">%s</div>'
        '<div class="offer-preview-btn">%s</div>'
        '<div class="offer-preview-off"%s>%s</div></div>'
        '<div class="offer-errors" role="alert" hidden></div>'
        '<div class="offer-actions">'
        '<button class="btn ghost small" type="button" data-copy>%s'
        '</button>'
        '<button class="btn danger small" type="button" data-delete>%s'
        '</button></div>'
        '</section>'
        % (esc(offer_card_title(offer, lang)),
           index, " checked" if offer["enabled"] else "",
           "Enabled" if en else "فعال",
           index, esc(offer["id"]),
           "Allowed plans" if en else "پلن‌های مجاز", plan_chips,
           "Duration" if en else "مدت", quick,
           "Months" if en else "ماه", index, offer["duration_months"],
           "Days" if en else "روز", index, offer["duration_days"],
           "Client cap" if en else "سقف مشتری",
           " checked" if cap_unlimited else "",
           "Unlimited" if en else "نامحدود",
           index, offer["max_clients"],
           " disabled" if cap_unlimited else "",
           "Volume (GB)" if en else "حجم (گیگ)",
           " checked" if vol_unlimited else "",
           "Unlimited" if en else "نامحدود",
           index, ("%g" % offer["volume_gb"]),
           " disabled" if vol_unlimited else "",
           "Price (Toman)" if en else "قیمت (تومان)",
           index, _fmt_toman(offer["price"]) if offer["price"] else "",
           "Display name (optional)" if en else
           "نام نمایشی (اختیاری)",
           "Persian name" if en else "نام فارسی", index,
           esc(offer["label_fa"]),
           "Empty = plan names" if en else "خالی = نام پلن‌ها",
           "English name" if en else "نام انگلیسی", index,
           esc(offer["label_en"]),
           "Empty = plan names" if en else "Empty = plan names",
           "What the buyer sees in the bot" if en else
           "چیزی که خریدار در ربات می‌بیند",
           esc(preview["chosen"]), esc(preview["duration_button"]),
           esc(preview["cap_button"]),
           "" if not offer["enabled"] else " hidden",
           "Disabled — not shown in the bot" if en else
           "غیرفعال است؛ در ربات نشان داده نمی‌شود",
           "Copy" if en else "کپی",
           "Delete" if en else "حذف"))


_OFFER_EDITOR_JS = r"""
<script>(function(){
var L=__LABELS__;
var list=document.getElementById("offer-list");
if(!list)return;
var count=document.getElementById("offer-count");
var empty=document.getElementById("offer-empty");
function num(v){v=String(v||"").replace(/[۰-۹]/g,function(c){return "۰۱۲۳۴۵۶۷۸۹".indexOf(c);}).replace(/[٠-٩]/g,function(c){return "٠١٢٣٤٥٦٧٨٩".indexOf(c);}).replace(/[^0-9.]/g,"");var n=parseFloat(v);return isNaN(n)?0:n;}
function fmt(n){return Math.round(n).toString().replace(/\B(?=(\d{3})+(?!\d))/g,",");}
function f(card,name){return card.querySelector('[data-f="'+name+'"]');}
function read(card){
  var plans=[];card.querySelectorAll('[data-f="plans"]').forEach(function(b){if(b.checked)plans.push(b.value);});
  return {plans:plans,months:num(f(card,"months").value),days:num(f(card,"days").value),
    cap:f(card,"cap_unlimited").checked?0:num(f(card,"max_clients").value),
    vol:f(card,"vol_unlimited").checked?0:num(f(card,"volume_gb").value),
    price:num(f(card,"price").value),enabled:f(card,"enabled").checked,
    label:(L.en?f(card,"label_en").value:f(card,"label_fa").value).trim()};}
function duration(o){var p=[];if(o.months)p.push(o.months+" "+L.month);if(o.days)p.push(o.days+" "+L.day);return p.join(" + ")||"—";}
function planNames(o){return o.plans.map(function(p){return L.plans[p]||p;}).join(" + ");}
function refresh(){
  var cards=[].slice.call(list.querySelectorAll("[data-offer-card]"));
  count.value=cards.length;empty.hidden=cards.length>0;
  var seen={};
  cards.forEach(function(card,i){
    card.querySelectorAll("[name]").forEach(function(el){
      el.name=el.name.replace(/^offer_\d+_/,"offer_"+i+"_");});
    var o=read(card);
    var capText=o.cap?L.cap+" "+o.cap+" "+L.clients:L.capUnlimited;
    var priceText=o.price?fmt(o.price)+" "+L.toman:L.noPrice;
    card.querySelector(".offer-title").textContent=
      (planNames(o)||L.noPlan)+" • "+duration(o)+" • "+capText+" • "+priceText;
    var label=o.label||planNames(o);
    card.querySelector(".offer-preview-chosen").textContent=
      label+" • "+duration(o)+" • "+L.capLabel+": "+(o.cap||L.unlimited);
    var btns=card.querySelectorAll(".offer-preview-btn");
    btns[0].textContent=duration(o)+" — "+L.fromPrice+" "+fmt(o.price)+" "+L.toman;
    btns[1].textContent=L.capLabel+": "+(o.cap||L.unlimited)+" — "+fmt(o.price)+" "+L.toman;
    card.querySelector(".offer-preview-off").hidden=o.enabled;
    f(card,"max_clients").disabled=f(card,"cap_unlimited").checked;
    f(card,"volume_gb").disabled=f(card,"vol_unlimited").checked;
    var errs=[];
    if(!o.plans.length)errs.push(L.errNoPlan);
    if(!o.months&&!o.days)errs.push(L.errDuration);
    if(o.enabled&&!o.price)errs.push(L.errPrice);
    var key=[o.plans.join("+"),o.months,o.days,o.cap,o.vol,o.price].join("|");
    if(seen[key])errs.push(L.errDuplicate);else seen[key]=1;
    var box=card.querySelector(".offer-errors");
    box.hidden=!errs.length;box.textContent=errs.join(" ");
    card.classList.toggle("has-error",!!errs.length);
  });
}
function newId(){return "offer-"+Date.now().toString(36)+Math.random().toString(36).slice(2,7);}
function bind(card){
  card.addEventListener("input",function(e){
    if(e.target.getAttribute("data-f")==="price"){
      var raw=num(e.target.value);e.target.value=raw?fmt(raw):"";}
    refresh();});
  card.addEventListener("change",refresh);
  card.querySelectorAll(".offer-quick").forEach(function(b){
    b.addEventListener("click",function(){
      f(card,"months").value=b.getAttribute("data-months");
      f(card,"days").value=0;refresh();});});
  card.querySelector("[data-delete]").addEventListener("click",function(){
    card.remove();refresh();});
  card.querySelector("[data-copy]").addEventListener("click",function(){
    var clone=card.cloneNode(true);
    clone.querySelectorAll("input").forEach(function(el,i){
      var src=card.querySelectorAll("input")[i];
      if(el.type==="checkbox")el.checked=src.checked;else el.value=src.value;});
    f(clone,"id").value=newId();
    card.after(clone);bind(clone);refresh();
    clone.scrollIntoView({behavior:"smooth",block:"center"});});
}
list.querySelectorAll("[data-offer-card]").forEach(bind);
document.getElementById("offer-add").addEventListener("click",function(){
  var tpl=document.getElementById("offer-template");
  var node=tpl.content.firstElementChild.cloneNode(true);
  f(node,"id").value=newId();
  list.appendChild(node);bind(node);refresh();
  node.scrollIntoView({behavior:"smooth",block:"center"});});
var form=list.closest("form");
if(form)form.addEventListener("submit",function(e){
  refresh();
  var bad=list.querySelector(".offer-card.has-error");
  if(bad){e.preventDefault();
    bad.scrollIntoView({behavior:"smooth",block:"center"});}});
refresh();
})();</script>
"""


def offers_editor_html(offers, lang="fa"):
    en = lang == "en"
    labels = {
        "en": en,
        "plans": {p: plan_label(p, lang) for p in PLANS},
        "month": "month" if en else "ماه",
        "day": "day" if en else "روز",
        "clients": "clients" if en else "مشتری",
        "cap": "cap" if en else "سقف",
        "capUnlimited": "unlimited cap" if en else "سقف نامحدود",
        "capLabel": "Client cap" if en else "سقف مشتری",
        "unlimited": "unlimited" if en else "نامحدود",
        "toman": "Toman" if en else "تومان",
        "noPrice": "no price" if en else "بدون قیمت",
        "noPlan": "No plan" if en else "بدون پلن",
        "fromPrice": "From" if en else "شروع از",
        "errNoPlan": "Pick at least one plan." if en else
            "حداقل یک پلن انتخاب کنید.",
        "errDuration": "Duration must not be zero." if en else
            "مدت نباید صفر باشد.",
        "errPrice": "An enabled package needs a price." if en else
            "بستهٔ فعال باید قیمت داشته باشد.",
        "errDuplicate": "Duplicate package — change or delete one."
            if en else "این بسته تکراری است؛ یکی را تغییر دهید یا حذف کنید.",
    }
    blank = {"id": "", "plans": ["gaming"], "price": 0,
             "duration_months": 1, "duration_days": 0,
             "max_clients": 0, "volume_gb": 0, "enabled": True,
             "label_fa": "", "label_en": ""}
    return (
        '<input type="hidden" id="offer-count" name="offer_count" '
        'value="%d">'
        '<div id="offer-list">%s</div>'
        '<div class="empty" id="offer-empty"%s>%s</div>'
        '<button class="btn ghost" type="button" id="offer-add">%s'
        '</button>'
        '<template id="offer-template">%s</template>%s'
        % (len(offers),
           "".join(offer_card_html(i, o, lang)
                   for i, o in enumerate(offers)),
           "" if not offers else " hidden",
           "No sale package yet." if en else
           "هنوز بستهٔ فروشی نیست.",
           "+ Add package" if en else "+ افزودن بسته",
           offer_card_html(0, blank, lang),
           _OFFER_EDITOR_JS.replace(
               "__LABELS__",
               json.dumps(labels, ensure_ascii=False))))


def bot_settings_form(req, settings, error=""):
    csrf = req.csrf_token()
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    webhook_status = settings.get("webhook_status") or ""
    if webhook_status == "connected":
        status_text = "Connected" if en else "متصل و آماده پاسخ‌گویی"
    elif not settings["enabled"]:
        status_text = "Off" if en else "خاموش"
    elif not settings["token_set"]:
        status_text = "Token not set" if en else "توکن تنظیم نشده"
    else:
        status_text = "Needs connection test" if en else "نیازمند تست اتصال"
    if settings["username"]:
        status_text += " (@%s)" % settings["username"]
    checked_raw = settings.get("webhook_checked_at") or \
        settings["last_checked_at"]
    checked = fmt_ts(int(checked_raw)) \
        if str(checked_raw).isdigit() else "—"
    webhook_status_label = {
        "connected": "Connected" if en else "متصل",
        "disabled": "Disabled" if en else "غیرفعال",
        "error": "Error" if en else "خطا",
    }.get(webhook_status, webhook_status or "—")
    last_error = settings.get("webhook_error") or settings["last_error"]
    seen = fmt_ts(int(settings["last_seen_at"])) \
        if settings["last_seen_at"].isdigit() else "—"

    # --- one Telegram manager; everything else defaults to them ---
    manager_id = settings.get("manager_chat_id") or ""
    manager_name = settings.get("manager_username") or \
        settings.get("contact_username") or DEFAULT_CONTACT_USERNAME
    if manager_id:
        manager_state = (
            "Connected: %s — order approvals, alerts, renewal "
            "reminders and backups all go to this account."
            % manager_name) if en else (
            "وصل است: %s — تأیید سفارش‌ها، هشدارها، یادآوری تمدید و "
            "بکاپ همه به همین حساب می‌روند." % manager_name)
    else:
        manager_state = (
            "Not connected yet. Tap the button, then from the %s "
            "account open the sales bot, press /start and send the "
            "one-time code. No numeric ID to type."
            % settings.get("contact_username",
                           DEFAULT_CONTACT_USERNAME)) if en else (
            "هنوز وصل نیست. دکمه را بزنید، بعد با حساب %s ربات فروش "
            "را باز کنید، /start بزنید و کد یک‌بارمصرف را بفرستید. "
            "آیدی عددی لازم نیست وارد کنید."
            % settings.get("contact_username",
                           DEFAULT_CONTACT_USERNAME))
    manager_html = (
        '<h3>%s</h3><p class="%s">%s</p>'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="text" name="bot_contact_username" dir="ltr" '
        'value="%s"><p class="muted small">%s</p></div>'
        '<div><label>&nbsp;</label>'
        '<button class="btn ghost" type="submit" '
        'formaction="/admin/bot/connect-code" formmethod="post">%s'
        '</button></div></div>'
        % ("Telegram manager" if en else "مدیر تلگرام",
           "muted" if manager_id else "muted",
           esc(manager_state),
           "Public support contact (shown to buyers)" if en else
           "آیدی تماس عمومی پشتیبانی (به خریدار نشان داده می‌شود)",
           esc(settings.get("contact_username",
                            DEFAULT_CONTACT_USERNAME)),
           "One field only; the manager above receives everything."
           if en else
           "فقط همین یک فیلد است؛ دریافت همه‌چیز با مدیر تلگرام بالاست.",
           "Connect / reconnect manager" if en else
           "اتصال / اتصال دوبارهٔ مدیر"))

    # --- bot texts: effective text prefilled, fa/en toggle ---
    effective = settings.get("effective_texts") or {}
    defaults = settings.get("text_defaults") or BOT_TEXT_DEFAULTS
    templates = [
        ("welcome", "Welcome", "خوش‌آمد"),
        ("rules", "Rules", "قوانین"),
        ("support", "Support text", "متن پشتیبانی"),
        ("renewal_message",
         "Renewal reminder — {plan} {days} {expiry}",
         "یادآوری تمدید — {plan} {days} {expiry}"),
        ("broadcast", "Broadcast template — {message}",
         "الگوی پیام همگانی — {message}"),
        ("reply", "Support-reply template — {message}",
         "الگوی پاسخ پشتیبانی — {message}"),
    ]
    text_blocks = []
    for base, label_en, label_fa in templates:
        for suffix in ("fa", "en"):
            key = "%s_%s" % (base, suffix)
            label = label_en if en else label_fa
            text_blocks.append(
                '<div class="bot-text" data-text-lang="%s">'
                '<label>%s (%s)</label>'
                '<textarea name="bot_%s" rows="4" '
                'data-default="%s">%s</textarea>'
                '<div class="text-tools">'
                '<button class="btn ghost small" type="button" '
                'data-reset-text>%s</button>'
                '<button class="btn ghost small" type="button" '
                'data-preview-text>%s</button></div>'
                '<div class="text-preview" hidden></div></div>'
                % (suffix, esc(label),
                   "FA" if suffix == "fa" else "EN", key,
                   esc(defaults.get(key, "")),
                   esc(effective.get(key, "")),
                   "Reset to default" if en else "بازگردانی پیش‌فرض",
                   "Preview" if en else "پیش‌نمایش"))
    initial_text_lang = "en" if en else "fa"
    texts_html = (
        '<div class="card"><h2>%s</h2>'
        '<p class="muted small">%s</p>'
        '<div class="text-lang-toggle" role="group">'
        '<button class="btn ghost small" type="button" '
        'data-text-lang-btn="fa">فارسی</button>'
        '<button class="btn ghost small" type="button" '
        'data-text-lang-btn="en">English</button></div>'
        '<div class="grid">%s</div></div>'
        '<script>(function(){'
        'var lang=%s;'
        'function show(l){lang=l;'
        'document.querySelectorAll("[data-text-lang]").forEach('
        'function(el){el.hidden=el.getAttribute("data-text-lang")!==l;});'
        'document.querySelectorAll("[data-text-lang-btn]").forEach('
        'function(b){b.classList.toggle("active",'
        'b.getAttribute("data-text-lang-btn")===l);});}'
        'document.querySelectorAll("[data-text-lang-btn]").forEach('
        'function(b){b.addEventListener("click",function(){'
        'show(b.getAttribute("data-text-lang-btn"));});});'
        'document.querySelectorAll("[data-reset-text]").forEach('
        'function(b){b.addEventListener("click",function(){'
        'var ta=b.closest(".bot-text").querySelector("textarea");'
        'ta.value=ta.getAttribute("data-default")||"";'
        'ta.dispatchEvent(new Event("input"));});});'
        'document.querySelectorAll("[data-preview-text]").forEach('
        'function(b){b.addEventListener("click",function(){'
        'var box=b.closest(".bot-text");'
        'var ta=box.querySelector("textarea");'
        'var pv=box.querySelector(".text-preview");'
        'var sample=ta.value'
        '.split("{plan}").join(%s)'
        '.split("{days}").join("3")'
        '.split("{expiry}").join("2027-01-01")'
        '.split("{message}").join(%s);'
        'pv.textContent=sample;pv.hidden=!pv.hidden;});});'
        'show(lang);})();</script>'
        % ("Bot texts" if en else "متن‌های ربات",
           "Each box shows the text the bot sends now. Untouched "
           "defaults stay defaults when saved." if en else
           "هر کادر متن فعلی ربات را نشان می‌دهد؛ پیش‌فرضِ دست‌نخورده "
           "با ذخیره همان پیش‌فرض می‌ماند.",
           "".join(text_blocks),
           json.dumps(initial_text_lang),
           json.dumps("Gaming" if en else "گیمینگ",
                      ensure_ascii=False),
           json.dumps("Sample message" if en else "متن نمونه",
                      ensure_ascii=False)))

    offers = list(settings.get("offers") or [])
    overrides = settings.get("destination_overrides") or {}
    override_fields = [
        ("bot_admin_telegram_id", overrides.get("orders", ""),
         "Order-approval chat override (empty = manager)" if en else
         "مقصد جایگزین تأیید سفارش (خالی = مدیر تلگرام)"),
        ("bot_alert_telegram_id", overrides.get("alert", ""),
         "Alert chat override (empty = manager)" if en else
         "مقصد جایگزین هشدارها (خالی = مدیر تلگرام)"),
        ("bot_renewal_telegram_id", overrides.get("renewal", ""),
         "Renewal-reminder chat override (empty = manager)" if en else
         "مقصد جایگزین یادآوری تمدید (خالی = مدیر تلگرام)"),
        ("bot_backup_chat_id", overrides.get("backup", ""),
         "Backup chat override (empty = manager)" if en else
         "مقصد جایگزین بکاپ (خالی = مدیر تلگرام)"),
    ]
    advanced_html = (
        '<details class="advanced"><summary>%s</summary>'
        '<p class="muted small">%s</p>'
        '<div class="grid2">%s</div>'
        '<label class="check"><input type="checkbox" '
        'name="bot_reminder_admin_copy"%s> %s</label>'
        '<label class="check"><input type="checkbox" '
        'name="bot_notify_admin"%s> %s</label>'
        '<label class="check"><input type="checkbox" '
        'name="bot_clear_token"> %s</label>'
        '</details>'
        % ("Advanced (optional overrides)" if en else
           "پیشرفته (مقصدهای جایگزین اختیاری)",
           "Leave empty to use the Telegram manager for everything."
           if en else
           "خالی بگذارید تا همه‌چیز به مدیر تلگرام برود.",
           "".join(
               '<div><label>%s</label>'
               '<input type="text" name="%s" dir="ltr" value="%s"></div>'
               % (esc(label), name, esc(value))
               for name, value, label in override_fields),
           " checked" if settings.get("reminder_admin_copy") else "",
           "Copy expiry reminders to the manager" if en else
           "نسخه یادآوری انقضا برای مدیر ارسال شود",
           " checked" if settings.get("notify_admin", True) else "",
           "Send admin alerts on Telegram" if en else
           "هشدارهای مدیریتی در تلگرام ارسال شود",
           "Clear the stored token" if en else "توکن ذخیره‌شده پاک شود"))

    body = (
        (alert_html("err", error) if error else "")
        + '<div class="card"><div class="bot-strip">'
        '<span class="status-dot %s"></span><div><b>%s</b>'
        '<div class="muted small">%s · %s: %s</div></div>'
        '<form method="post" action="/admin/bot/test-connection" '
        'style="margin-inline-start:auto">%s'
        '<button class="btn ghost small" type="submit">%s</button></form>'
        '</div>%s'
        '<details class="advanced"><summary>%s</summary><dl>'
        '<dt>webhook</dt><dd>%s</dd>'
        '<dt>%s</dt><dd>%s</dd>'
        '<dt>%s</dt><dd>%s</dd>'
        '<dt>%s</dt><dd>%s</dd></dl></details></div>'
        % (("ok" if webhook_status == "connected"
            else "err" if settings["enabled"] else ""),
           esc(status_text),
           "Sales bot" if en else "ربات فروش",
           "Last activity" if en else "آخرین فعالیت ربات", seen,
           csrf_field(csrf),
           "Test connection" if en else "تست اتصال",
           alert_html("err", last_error)
           if settings["enabled"] and last_error else "",
           "Connection details" if en else "جزئیات اتصال",
           esc(webhook_status_label),
           "Last connection check" if en else "آخرین بررسی اتصال",
           checked,
           "Last error" if en else "آخرین خطا",
           esc(last_error or "—"),
           "Bot token" if en else "توکن ربات",
           mask_secret(settings["token_set"], lang))
        + '<form method="post" action="/admin/bot">%s'
        '<div class="card"><h2>%s</h2>'
        '<label class="check"><input type="checkbox" name="bot_enabled"%s>'
        ' %s</label>'
        '<div><label>%s</label>'
        '<input type="password" name="bot_token" dir="ltr" '
        'autocomplete="off" placeholder="%s"></div>'
        '%s'
        '<h3>%s</h3>'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="text" name="payment_card_number" dir="ltr" '
        'inputmode="numeric" value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="text" name="payment_card_holder" value="%s"></div>'
        '</div></div>'
        '%s%s'
        '<div class="form-foot">'
        '<button class="btn" type="submit">%s</button></div></form>'
        % (csrf_field(csrf),
           "Bot & payment" if en else "ربات و پرداخت",
           " checked" if settings["enabled"] else "",
           "Sales bot enabled" if en else "ربات فروش فعال باشد",
           ("Bot token (empty = unchanged; current: %s)"
            % mask_secret(settings["token_set"], lang)) if en else
           ("توکن ربات (خالی = بدون تغییر؛ مقدار فعلی: %s)"
            % mask_secret(settings["token_set"], lang)),
           "Paste a new token" if en else "توکن جدید را اینجا بگذارید",
           manager_html,
           "Card-to-card payment" if en else "پرداخت کارت‌به‌کارت",
           "Card number" if en else "شماره کارت",
           esc(settings["payment"]["card_number"]),
           "Card holder name" if en else "نام صاحب کارت",
           esc(settings["payment"]["card_holder"]),
           texts_html,
           advanced_html,
           "Save & connect" if en else "ذخیره و اتصال خودکار"))
    return body


def handle_bot_settings(app, req, conn):
    lang = getattr(req, "lang", "en")
    if req.method == "GET":
        settings = load_bot_settings(app, conn)
        msg = req.query.get("msg", "")
        body = settings_tabs(lang, "bot") + (
            alert_html("err" if msg == "bot_connection_error" else "ok",
                       msg_text(req, msg)) if msg in MSG_FA else "") \
            + bot_settings_form(req, settings)
        return respond(req, 200, page(req, t(lang, "settings"), body,
                                      authed=True, csrf=req.csrf_token()))
    previous_token = load_bot_settings(
        app, conn, include_token=True).get("token", "")
    form = req.form
    admin_id = (form.get("bot_admin_telegram_id") or "").strip()
    if admin_id and not re.match(r"^\d{3,20}$", admin_id):
        settings = load_bot_settings(app, conn)
        return respond(req, 400, page(
            req, "ربات فروش",
            settings_tabs(lang, "bot") + bot_settings_form(req, settings,
                              "آیدی تلگرام مدیر باید عددی باشد."),
            authed=True, csrf=req.csrf_token()))
    for field in ("bot_alert_telegram_id", "bot_renewal_telegram_id"):
        value = (form.get(field) or "").strip()
        if value and not re.match(r"^\d{3,20}$", value):
            settings = load_bot_settings(app, conn)
            return respond(req, 400, page(
                req, "ربات فروش",
                bot_settings_form(
                    req, settings,
                    "Alert/renewal Telegram ID must be numeric."
                    if getattr(req, "lang", "en") == "en" else
                    "آیدی تلگرام هشدار/تمدید باید عددی باشد."),
                authed=True, csrf=req.csrf_token()))
    welcome = (form.get("bot_welcome_fa")
               or form.get("bot_welcome_text") or "").strip()
    if len(welcome) > 2000:
        settings = load_bot_settings(app, conn)
        return respond(req, 400, page(
            req, "ربات فروش",
            settings_tabs(lang, "bot") + bot_settings_form(req, settings,
                              "متن خوشامد بیش از حد بلند است."),
            authed=True, csrf=req.csrf_token()))
    # Sale-package cards: the one pricing source. A stale form that
    # still posts the old simple plan_* fields is converted to the
    # equivalent cards instead of writing a second pricing copy.
    def _num(value):
        text = str(value or "")
        for fa_digit, en_digit in zip("۰۱۲۳۴۵۶۷۸۹", "0123456789"):
            text = text.replace(fa_digit, en_digit)
        for ar_digit, en_digit in zip("٠١٢٣٤٥٦٧٨٩", "0123456789"):
            text = text.replace(ar_digit, en_digit)
        return re.sub(r"[^0-9.]", "", text)

    def _int_field(name):
        text = _num(form.get(name))
        return int(float(text)) if text else 0

    offers = None
    offer_error = None
    if "offer_count" in form:
        offers = []
        try:
            offer_count = int(form.get("offer_count") or 0)
        except ValueError:
            offer_count = 0
        for index in range(max(0, min(offer_count, 50))):
            offer_id = (form.get("offer_%d_id" % index) or "").strip()
            offer_plans = normalize_allowed_plans(
                req.form_multi.get("offer_%d_plans" % index, []),
                allow_empty=True)
            try:
                price = _int_field("offer_%d_price" % index)
                card = {
                    "id": offer_id,
                    "plans": offer_plans,
                    "price": price,
                    "duration_months": _int_field(
                        "offer_%d_months" % index),
                    "duration_days": _int_field(
                        "offer_%d_days" % index),
                    "max_clients": _int_field(
                        "offer_%d_max_clients" % index),
                    "volume_gb": float(_num(
                        form.get("offer_%d_volume_gb" % index)) or 0),
                    "enabled": bool(
                        form.get("offer_%d_enabled" % index)),
                    "label_fa": (form.get(
                        "offer_%d_label_fa" % index) or "").strip(),
                    "label_en": (form.get(
                        "offer_%d_label_en" % index) or "").strip(),
                }
            except ValueError:
                offer_error = "invalid"
                continue
            if not offer_id and not offer_plans and price == 0:
                continue  # blank spare card from an old form
            offers.append(card)
    elif any(("plan_%s_price" % plan) in form
             for plan in PLANS + LEGACY_PLANS):
        offers = []
        try:
            for plan in PLANS + LEGACY_PLANS:
                if ("plan_%s_price" % plan) not in form:
                    continue
                offers.append({
                    "id": plan,
                    "plans": normalize_allowed_plans(
                        [p for p in PLANS + LEGACY_PLANS if form.get(
                            "plan_%s_allowed_%s" % (plan, p))],
                        fallback=plan),
                    "price": _int_field("plan_%s_price" % plan),
                    "duration_months": _int_field(
                        "plan_%s_months" % plan),
                    "duration_days": _int_field(
                        "plan_%s_days" % plan),
                    "max_clients": _int_field(
                        "plan_%s_max_clients" % plan),
                    "volume_gb": 0,
                    "enabled": bool(form.get(
                        "plan_%s_enabled" % plan)),
                    "label_fa": "", "label_en": "",
                })
        except ValueError:
            offer_error = "invalid"
    else:
        offers = None
    # Card ids are technical: never shown, auto-fixed when missing
    # or duplicated (copy/paste of a card in the browser).
    seen_ids = set()
    for index, card in enumerate(offers or []):
        base_id = card["id"] or "offer-%d" % (index + 1)
        offer_id, suffix = base_id, 2
        while offer_id in seen_ids:
            offer_id = "%s-%d" % (base_id, suffix)
            suffix += 1
        card["id"] = offer_id[:64]
        seen_ids.add(card["id"])
    if not offer_error and offers is not None:
        try:
            offers = validate_bot_offers(offers)
        except (ValueError, TypeError):
            offer_error = "invalid"
    if not offer_error and len(
            {_offer_terms_key(o) for o in (offers or [])}) != len(offers or []):
        offer_error = "duplicate"
    if not offer_error and any(
            o["enabled"] and o["price"] <= 0 for o in (offers or [])):
        offer_error = "zero_price"
    if offer_error:
        settings = load_bot_settings(app, conn)
        settings["offers"] = offers
        messages = {
            "invalid": (
                "Sale packages are invalid: each needs at least one "
                "plan, non-negative price/cap/volume and a positive "
                "duration." if lang == "en" else
                "بسته‌های فروش معتبر نیستند: هر بسته حداقل یک پلن، "
                "قیمت/سقف/حجم نامنفی و مدت مثبت لازم دارد."),
            "duplicate": (
                "Two sale packages are identical; change or delete "
                "one." if lang == "en" else
                "دو بستهٔ فروش کاملاً یکسان‌اند؛ یکی را تغییر دهید "
                "یا حذف کنید."),
            "zero_price": (
                "An enabled package needs a positive price; zero "
                "means not for sale, not free." if lang == "en" else
                "بستهٔ فعال باید قیمت مثبت داشته باشد؛ قیمت صفر "
                "یعنی فروش بسته است، نه رایگان. بسته را غیرفعال "
                "کنید یا قیمت بگذارید."),
        }
        return respond(req, 400, page(
            req, "ربات فروش",
            settings_tabs(lang, "bot") + bot_settings_form(
                req, settings, messages[offer_error]),
            authed=True, csrf=req.csrf_token()))
    backup_chat_id = (form.get("bot_backup_chat_id") or "").strip()
    if backup_chat_id and not re.match(r"^-?\d{3,20}$", backup_chat_id):
        settings = load_bot_settings(app, conn)
        return respond(req, 400, page(
            req, "ربات فروش",
            bot_settings_form(
                req, settings,
                "Backup chat ID must be numeric."
                if getattr(req, "lang", "en") == "en" else
                "آیدی چت بکاپ باید عددی باشد."),
            authed=True, csrf=req.csrf_token()))
    token = (form.get("bot_token") or "").strip()
    if token and not re.match(r"^\d{5,}:[A-Za-z0-9_\-]{20,}$", token):
        settings = load_bot_settings(app, conn)
        return respond(req, 400, page(
            req, "ربات فروش",
            settings_tabs(lang, "bot") + bot_settings_form(req, settings,
                              "قالب توکن ربات معتبر نیست."),
            authed=True, csrf=req.csrf_token()))
    card_digits = re.sub(r"\D", "",
                         form.get("payment_card_number") or "")
    card_holder_value = (form.get("payment_card_holder") or "").strip()
    if card_digits and not (16 <= len(card_digits) <= 19):
        settings = load_bot_settings(app, conn)
        return respond(req, 400, page(
            req, "ربات فروش",
            bot_settings_form(
                req, settings,
                "شماره کارت باید ۱۶ تا ۱۹ رقم باشد."),
            authed=True, csrf=req.csrf_token()))
    if card_digits and not card_holder_value:
        settings = load_bot_settings(app, conn)
        return respond(req, 400, page(
            req, "ربات فروش",
            bot_settings_form(
                req, settings,
                "نام صاحب کارت لازم است؛ خریدار شماره کارت و صاحب "
                "کارت را با هم می‌بیند."),
            authed=True, csrf=req.csrf_token()))
    contact_raw = (form.get("bot_contact_username") or "").strip()
    if contact_raw and not re.match(
            r"^@?[A-Za-z0-9_]{5,32}$", contact_raw):
        settings = load_bot_settings(app, conn)
        return respond(req, 400, page(
            req, "ربات فروش",
            bot_settings_form(
                req, settings,
                "نام کاربری تماس معتبر نیست (مثل @YourSupport)."),
            authed=True, csrf=req.csrf_token()))
    for key in ("rules_fa", "rules_en"):
        if len((form.get("bot_" + key) or "").strip()) > 7000:
            settings = load_bot_settings(app, conn)
            return respond(req, 400, page(
                req, "ربات فروش",
                bot_settings_form(
                    req, settings,
                    "متن قوانین بیش از حد بلند است."),
                authed=True, csrf=req.csrf_token()))
    try:
        trial_price_1 = int(form.get("bot_trial_price_1") or 0)
        trial_price_3 = int(form.get("bot_trial_price_3") or 0)
        if not (0 <= trial_price_1 <= 10 ** 12
                and 0 <= trial_price_3 <= 10 ** 12):
            raise ValueError("trial price out of range")
    except ValueError:
        settings = load_bot_settings(app, conn)
        return respond(req, 400, page(
            req, "ربات فروش",
            bot_settings_form(
                req, settings,
                "قیمت تست باید عدد نامنفی باشد؛ مقدار نامعتبر "
                "بی‌صدا صفر (رایگان) نمی‌شود."),
            authed=True, csrf=req.csrf_token()))
    # admin_id here is only the advanced order-approval override:
    # empty means the connected manager, never "no approver".
    manager_id = manager_chat_id(load_bot_settings(app, conn))
    # Changing the public contact invalidates numeric alert/renewal
    # chats captured for the old account: a resubmitted (prefilled)
    # old id is cleared, a deliberately typed new id is kept.
    prev_contact = normalize_contact_username(
        get_setting(conn, "bot_contact_username", ""))
    new_contact = normalize_contact_username(
        form.get("bot_contact_username") or "")
    alert_id = (form.get("bot_alert_telegram_id") or "").strip()
    renewal_id = (form.get("bot_renewal_telegram_id") or "").strip()
    if prev_contact and new_contact.lower() != prev_contact.lower():
        if alert_id == get_setting(conn, "bot_alert_telegram_id", ""):
            alert_id = ""
        if renewal_id == get_setting(
                conn, "bot_renewal_telegram_id", ""):
            renewal_id = ""
    set_setting(conn, "bot_enabled",
                "1" if form.get("bot_enabled") else "0")
    if form.get("bot_enabled"):
        set_setting(conn, "dns_sales_enabled", "1")
    set_setting(conn, "bot_admin_telegram_id", admin_id or manager_id)
    set_setting(conn, "bot_alert_telegram_id", alert_id)
    set_setting(conn, "bot_renewal_telegram_id", renewal_id)
    card_number = re.sub(r"\D", "",
                         form.get("payment_card_number") or "")[:32]
    card_holder = (form.get("payment_card_holder") or "").strip()[:128]
    set_setting(conn, "bot_card_number", card_number)
    set_setting(conn, "payment_card_number", card_number)
    set_setting(conn, "bot_card_holder", card_holder)
    set_setting(conn, "payment_card_holder", card_holder)
    contact = normalize_contact_username(
        form.get("bot_contact_username") or "")
    set_setting(conn, "bot_contact_username", contact)
    set_setting(conn, "bot_renewal_contact_username", contact)
    set_setting(conn, "bot_backup_chat_id", backup_chat_id)
    set_setting(conn, "bot_reminder_admin_copy",
                "1" if form.get("bot_reminder_admin_copy") else "0")
    for key in BOT_TEXT_KEYS:
        # Prefilled defaults persist as "" (still the default);
        # only a real edit becomes a stored override.
        if "bot_" + key in form:
            set_setting(conn, "bot_" + key,
                        stored_bot_text(key, form.get("bot_" + key)))
    save_bot_offers(conn, offers)
    set_setting(conn, "bot_welcome_text", welcome)
    set_setting(conn, "bot_notify_admin",
                "1" if form.get("bot_notify_admin") else "0")
    if any(k in form for k in ("bot_trial_enabled",
                               "bot_trial_price_1",
                               "bot_trial_price_3",
                               "bot_trial_allowed_plans")):
        set_setting(conn, "bot_trial_enabled",
                    "1" if form.get("bot_trial_enabled") else "0")
        set_setting(conn, "bot_trial_price_1", trial_price_1)
        set_setting(conn, "bot_trial_price_3", trial_price_3)
        trial_allowed = normalize_allowed_plans(
            req.form_multi.get("bot_trial_allowed_plans", []),
            fallback="gaming")
        set_setting(conn, "bot_trial_allowed_plans",
                    json.dumps(trial_allowed))
    if form.get("bot_clear_token"):
        set_setting(conn, "bot_token_enc", "")
    elif token:
        try:
            set_setting(conn, "bot_token_enc", encrypt_secret(app, token))
        except Exception:
            conn.rollback()
            settings = load_bot_settings(app, conn)
            return respond(req, 503, page(
                req, "ربات فروش",
                bot_settings_form(
                    req, settings,
                    "ذخیرهٔ امن توکن ممکن نشد: کلید رمزنگاری بیرون از "
                    "دیتابیس در دسترس نیست (RMD_BOT_SECRET_KEY یا "
                    "فایل کلید کنار دیتابیس). توکن ذخیره نشد."),
                authed=True, csrf=req.csrf_token()))
    conn.commit()
    result = sync_bot_webhook(app, conn, previous_token=previous_token)
    conn.commit()
    if result["status"] == "connected":
        msg = "bot_connected"
    elif result["status"] == "disabled":
        msg = "bot_disconnected"
    else:
        msg = "bot_connection_error"
    return redirect(req, "/admin/settings?tab=bot&msg=" + msg)


def handle_bot_connect_code(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    code = make_admin_connect_code(app, conn)
    conn.commit()
    settings = load_bot_settings(app, conn)
    body = (
        '<div class="card"><h1>%s</h1>'
        '<p>%s</p><div class="keybox">/connectadmin %s</div>'
        '<p class="muted">%s</p>'
        '<p><a href="/admin/settings?tab=bot">%s</a></p></div>'
        % ("Connect alert chat" if en else "اتصال چت هشدار",
           ("From the %s account, open the sales bot, press /start "
            "and send this command within one hour:"
            % settings["contact_username"]) if en else
           ("با حساب %s ربات فروش را باز کنید، /start بزنید و این "
            "دستور را ظرف یک ساعت بفرستید:"
            % settings["contact_username"]),
           esc(code),
           "The code is one-time; only its hash is stored." if en
           else "کد یک‌بارمصرف است؛ فقط هش آن ذخیره شده است.",
           t(lang, "back")))
    return respond(req, 200, page(req, "Connect" if en else "اتصال",
                                  body, authed=True,
                                  csrf=req.csrf_token()))


def handle_bot_test_connection(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    result = sync_bot_webhook(app, conn)
    conn.commit()
    if result["status"] == "connected":
        text = ("Connected to Telegram%s. Webhook is active; send "
                "/start to the bot." % (
                    (" (@%s)" % result["username"])
                    if result["username"] else "")) if en else (
                "اتصال به تلگرام برقرار است%s. اتصال تلگرام فعال است؛ به ربات "
                "/start بزنید." % (
                    (" (@%s)" % result["username"])
                    if result["username"] else ""))
        kind, status = "ok", 200
    elif result["status"] == "disabled":
        text = "The bot is off; its Telegram webhook was removed."             if en else "ربات خاموش است و اتصال تلگرام تلگرام آن حذف شد."
        kind, status = "warn", 200
    else:
        text = ("Connection failed: %s" % result["error"]) if en else             ("اتصال انجام نشد: %s" % result["error"])
        kind, status = "err", 502
    body = (settings_tabs(lang, "bot")
            + '<div class="card"><h2>%s</h2>%s'
            '<p><a href="/admin/settings?tab=bot">%s</a></p></div>'
            % ("Test connection" if en else "تست اتصال",
               alert_html(kind, text), t(lang, "back")))
    return respond(req, status, page(
        req, "Test connection" if en else "تست اتصال", body,
        authed=True, csrf=req.csrf_token()))


def _advanced_error(req, message, status=400):
    lang = getattr(req, "lang", "en")
    body = ('<div class="card"><h1>%s</h1>%s'
            '<p><a href="/admin/settings?tab=advanced">%s</a></p></div>'
            % ("Advanced" if lang == "en" else "پیشرفته",
               alert_html("err", message), t(lang, "back")))
    return respond(req, status, page(
        req, "Advanced" if lang == "en" else "پیشرفته", body,
        authed=True, csrf=req.csrf_token()))


def advanced_html(app, conn, lang, csrf="", plan_rules_card="",
                  req=None, role="admin"):
    """Real server-panel features in master Settings -> Advanced:
    node status/health/stats, diagnostics, access policy, REST API,
    panel admins, security, branding, subscription portal, connection
    guide, event log and cache/update operations."""
    en = lang == "en"
    now = app.now()
    query = getattr(req, "query", {}) or {}
    gateways = conn.execute(
        "SELECT * FROM gateways ORDER BY created_at").fetchall()
    total_usage = sum(int(g["usage_bytes"] or 0) for g in gateways)
    total_clients = sum(int(g["last_client_count"] or 0) for g in gateways)
    online = sum(1 for g in gateways
                 if gateway_status_key(g, now) == "online")
    rows = ""
    for gw in gateways:
        health = [gw["last_health_status"] or "—"]
        if gw["cpu_percent"] is not None:
            health.append("CPU %.0f%%" % gw["cpu_percent"])
        if gw["memory_percent"] is not None:
            health.append("RAM %.0f%%" % gw["memory_percent"])
        if gw["disk_percent"] is not None:
            health.append("Disk %.0f%%" % gw["disk_percent"])
        if gw["last_health_message"]:
            health.append(gw["last_health_message"])
        rows += (
            '<tr><td data-label="%s"><b>%s</b><span class="sub mono">%s</span></td>'
            '<td data-label="%s">%s %s<span class="sub">%s: %s</span></td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s"><span class="mono">%s · %s</span></td>'
            '<td data-label="%s">%s</td>'
            '<td class="actions-cell">%s</td></tr>'
            % ("Node" if en else "نود", esc(gw["name"]),
               esc(gw["server_ip"] or gw["domain"] or "—"),
               "Status" if en else "وضعیت",
               _gateway_badge(gw, now, lang), _approval_badge(gw, lang),
               "last heartbeat" if en else "آخرین اتصال خودکار",
               esc(ago_text(gw["last_heartbeat_at"], now, lang)),
               "Health" if en else "سلامت", esc(" · ".join(health)),
               "Usage (clients · traffic)" if en else "مصرف (کلاینت · ترافیک)",
               "—" if gw["last_client_count"] is None else gw["last_client_count"],
               esc(human_bytes(gw["usage_bytes"])),
               "Version" if en else "نسخه", esc(gw["version"] or "—"),
               ('<form method="post" action="/admin/nodes/gateways/%s/update-latest">%s'
                '<button class="btn small" type="submit">%s</button></form>'
                '<form method="post" action="/admin/nodes/gateways/%s/%s">%s'
                '<button class="btn ghost small" type="submit">%s</button></form>'
                '<form method="post" action="/admin/nodes/gateways/%s/join-code">%s'
                '<button class="btn ghost small" type="submit">%s</button></form>'
                % (esc(gw["id"]), csrf_field(csrf),
                   "⬆ Update node" if en else "⬆ آپدیت نود",
                   esc(gw["id"]),
                   "disable" if gw["enabled"] else "enable",
                   csrf_field(csrf),
                   ("Disable" if en else "غیرفعال‌کردن") if gw["enabled"]
                   else ("Enable" if en else "فعال‌کردن"),
                   esc(gw["id"]), csrf_field(csrf),
                   "New join code" if en else "کد اتصال تازه"))))
    nodes_card = (
        '<div class="card"><h2>%s</h2>'
        '<p class="muted">%s: <b>%d/%d</b> · %s: <b>%d</b> · %s: <b>%s</b></p>%s</div>'
        % ("Node status & health" if en else "وضعیت و سلامت نودها",
           "Online" if en else "آنلاین", online, len(gateways),
           "Clients" if en else "کلاینت", total_clients,
           "Total usage" if en else "مصرف کل", esc(human_bytes(total_usage)),
           ('<div class="table-wrap"><table class="responsive"><thead><tr>'
            '<th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th></th>'
            '</tr></thead><tbody>%s</tbody></table></div>'
            % ("Node" if en else "نود", "Status" if en else "وضعیت",
               "Health" if en else "سلامت",
               "Usage" if en else "مصرف", "Version" if en else "نسخه",
               rows)) if rows else
           '<div class="empty">%s</div>' % (
               "No node connected yet." if en else "هنوز نودی وصل نشده است.")))

    # --- heartbeat stats (summary + per node, cache hit ratio) ---
    def _hit_ratio(stats):
        hits = int(stats.get("cache_hits") or 0)
        misses = int(stats.get("cache_misses") or 0)
        if hits + misses == 0:
            return "—"
        return "%.1f%%" % (100.0 * hits / (hits + misses))

    totals = {}
    stat_rows = ""
    for gw in gateways:
        stats = gateway_stats(gw)
        for key in ("dns_queries", "access_denied", "rate_limited",
                    "active_relays", "total_relays", "cache_items",
                    "cache_hits", "cache_misses", "goroutines"):
            totals[key] = totals.get(key, 0) + int(stats.get(key) or 0)
        mem = stats.get("mem_used_mb")
        stat_rows += (
            '<tr><td><b>%s</b></td><td class="mono">%s</td>'
            '<td class="mono">%s / %s</td><td class="mono">%s</td>'
            '<td class="mono">%s (%s)</td><td class="mono">%s / %s</td>'
            '<td class="mono">%s</td><td class="mono">%s</td></tr>'
            % (esc(gw["name"]),
               stats.get("dns_queries", "—"),
               stats.get("access_denied", "—"),
               stats.get("rate_limited", "—"),
               "%s/%s" % (stats.get("active_relays", "—"),
                          stats.get("total_relays", "—")),
               stats.get("cache_items", "—"), _hit_ratio(stats),
               stats.get("cache_hits", "—"),
               stats.get("cache_misses", "—"),
               stats.get("goroutines", "—"),
               ("%.0f MB" % mem) if isinstance(mem, (int, float))
               else "—"))
    stats_card = (
        '<div class="card"><h2>%s</h2>'
        '<p class="muted">%s: <b>%d</b> · %s: <b>%d</b> · %s: <b>%d</b>'
        ' · %s: <b>%d/%d</b> · %s: <b>%d</b> (%s) · %s: <b>%d</b></p>%s'
        '<p class="muted small">%s</p></div>'
        % ("Node heartbeat stats" if en else "آمار heartbeat نودها",
           "DNS queries" if en else "کوئری DNS",
           totals.get("dns_queries", 0),
           "Access denied" if en else "دسترسی ردشده",
           totals.get("access_denied", 0),
           "Rate limited" if en else "محدودشده با نرخ",
           totals.get("rate_limited", 0),
           "Relays active/total" if en else "رله فعال/کل",
           totals.get("active_relays", 0),
           totals.get("total_relays", 0),
           "Cache items" if en else "آیتم کش",
           totals.get("cache_items", 0),
           _hit_ratio(totals),
           "Goroutines", totals.get("goroutines", 0),
           ('<div class="table-wrap"><table class="responsive">'
            '<thead><tr><th>%s</th><th>DNS</th><th>%s</th><th>%s</th>'
            '<th>%s</th><th>%s</th><th>Goroutines</th>'
            '<th>RAM</th></tr></thead><tbody>%s</tbody></table></div>'
            % ("Node" if en else "نود",
               "denied/limited" if en else "ردشده/محدودشده",
               "relays" if en else "رله",
               "cache (hit ratio)" if en else "کش (نسبت hit)",
               "hits/misses", stat_rows)) if stat_rows else
           '<div class="empty">%s</div>' % (
               "No node stats yet." if en else
               "هنوز آماری از نودها نیامده است."),
           "Counters are since node start, reported on heartbeat."
           if en else
           "شمارنده‌ها از شروع نودند و با heartbeat گزارش می‌شوند."))

    # --- diagnostics ---
    diag_rows = ""
    for gw in gateways:
        applied = gw["last_applied_config_version"]
        config_v = int(gw["config_version"] or 0)
        age = (now - int(gw["last_heartbeat_at"])
               if gw["last_heartbeat_at"] else None)
        status_key = gateway_status_key(gw, now)
        if gw["approval_status"] != "approved":
            verdict = ("Awaiting approval" if en else
                       "در انتظار تأیید مدیر")
        elif status_key != "online":
            verdict = ("Offline — check the node service/network"
                       if en else
                       "آفلاین — سرویس/شبکهٔ نود را بررسی کنید")
        elif applied is None:
            verdict = ("No applied config reported yet" if en else
                       "هنوز نسخهٔ اعمال‌شده گزارش نشده")
        elif int(applied) < config_v:
            verdict = ("Config pending next heartbeat" if en else
                       "کانفیگ در انتظار heartbeat بعدی")
        elif int(applied) > config_v:
            verdict = ("Node config is ahead of panel (restored "
                       "backup?); it rebases on heartbeat" if en else
                       "کانفیگ نود از پنل جلوتر است (بکاپ قدیمی؟)؛ "
                       "در heartbeat هم‌تراز می‌شود")
        else:
            verdict = "Healthy" if en else "سالم"
        diag_rows += (
            '<tr><td><b>%s</b></td><td>%s</td>'
            '<td class="mono">%s / %s</td><td class="mono">%s</td>'
            '<td>%s</td></tr>'
            % (esc(gw["name"]), esc(status_key),
               "—" if applied is None else applied, config_v,
               ("%ds" % age) if age is not None else "—",
               esc(verdict)))
    domain = panel_domain(app)
    domain_result = ""
    if query.get("diag") == "1":
        if not domain:
            domain_result = (
                "Panel domain is not configured (central_url)."
                if en else
                "دامنهٔ پنل تنظیم نشده است (central_url).")
        else:
            try:
                answers = _doh_records(app, domain, "A")
                domain_result = (
                    "%s → %s" % (domain, ", ".join(answers))
                    if answers else
                    ("%s has no A record." % domain if en else
                     "برای %s رکورد A پیدا نشد." % domain))
            except Exception as exc:
                domain_result = (
                    "Resolving %s failed: %s" % (domain, exc)
                    if en else
                    "رزولوشن %s ناموفق بود: %s" % (domain, exc))
    diagnostics_card = (
        '<div class="card"><h2>%s</h2>%s'
        '<p><a class="btn ghost small" '
        'href="/admin/settings?tab=advanced&amp;diag=1">%s</a></p>%s'
        '</div>'
        % ("Diagnostics" if en else "عیب‌یابی",
           ('<div class="table-wrap"><table class="responsive">'
            '<thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th>'
            '<th>%s</th></tr></thead><tbody>%s</tbody></table></div>'
            % ("Node" if en else "نود", "Status" if en else "وضعیت",
               "applied/config" if en else "اعمال‌شده/کانفیگ",
               "heartbeat age" if en else "سن heartbeat",
               "Verdict" if en else "نتیجه", diag_rows))
           if diag_rows else
           '<div class="empty">%s</div>' % (
               "No node yet." if en else "هنوز نودی نیست."),
           "Resolve panel domain" if en else "رزولوشن دامنهٔ پنل",
           ('<p class="mono">%s</p>' % esc(domain_result))
           if domain_result else
           ('<p class="muted small">%s: <span class="mono">%s</span></p>'
            % ("Panel domain" if en else "دامنهٔ پنل",
               esc(domain or "—")))))

    plan_defs = get_plan_definitions(conn)
    active_keys = plan_defs.get("gaming", [])
    games = "".join(
        '<span class="badge %s">%s</span> '
        % ("b-active" if key in active_keys else "b-disabled",
           esc(label_en if en else label_fa))
        for key, label_en, label_fa in PLAN_POLICY_CATALOG)
    games_card = (
        '<div class="card"><h2>%s (%d/%d)</h2><p>%s</p>'
        '<p class="muted small">%s</p></div>'
        % ("Active games" if en else "بازی‌های فعال",
           len([k for k in active_keys if k in PLAN_POLICY_KEYS]),
           len(PLAN_POLICY_CATALOG), games,
           "Change them under Settings → General → Plan rules; "
           "they sync to every node on its next heartbeat." if en else
           "از تنظیمات ← عمومی ← قوانین پلن‌ها تغییرشان بده؛ "
           "در اتصال خودکار بعدی به همه نودها همگام می‌شود."))

    # --- access policy: custom domains / allow_all / rate / upstreams ---
    policy = access_policy(conn)
    rules_card = (
        '<div class="card"><h2>%s</h2>'
        '<form method="post" action="/admin/advanced/rules">%s'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<textarea name="custom_blocked_domains" dir="ltr" rows="5">'
        '%s</textarea></div>'
        '<div><label>%s</label>'
        '<textarea name="custom_direct_domains" dir="ltr" rows="5">'
        '%s</textarea></div></div>'
        '<div class="grid2">'
        '<div><label class="check"><input type="checkbox" '
        'name="access_allow_all"%s> %s</label>'
        '<p class="muted small">%s</p></div>'
        '<div><label>%s</label>'
        '<input type="number" name="rate_limit_qps" dir="ltr" '
        'min="0" max="100000" value="%d"></div></div>'
        '<label>%s</label>'
        '<textarea name="node_upstreams" dir="ltr" rows="3">%s'
        '</textarea>'
        '<p class="muted small">%s</p>'
        '<div class="form-foot"><button class="btn" type="submit">%s'
        '</button></div></form></div>'
        % ("Custom domain rules & access" if en else
           "قوانین سفارشی دامنه و دسترسی",
           csrf_field(csrf),
           "Blocked domains (one per line, *.example.com ok)"
           if en else
           "دامنه‌های مسدود (هر خط یکی، *.example.com مجاز)",
           esc("\n".join(policy["custom_blocked"])),
           "Direct domains (one per line)" if en else
           "دامنه‌های مستقیم (هر خط یکی)",
           esc("\n".join(policy["custom_direct"])),
           " checked" if policy["allow_all"] else "",
           "allow_all — serve unknown IPs too" if en else
           "allow_all — به IPهای ناشناس هم سرویس بده",
           "Off by default; only registered IPs are served."
           if en else
           "پیش‌فرض خاموش است؛ فقط IPهای ثبت‌شده سرویس می‌گیرند.",
           "Rate limit QPS per tenant (0 = node default)" if en else
           "محدودیت نرخ QPS هر نود منطقی (۰ = پیش‌فرض نود)",
           policy["rate_limit_qps"],
           "Upstream DNS servers (public IPs, port 53, one per line; "
           "empty = node default)" if en else
           "آپ‌استریم‌های DNS (IP عمومی، پورت ۵۳، هر خط یکی؛ "
           "خالی = پیش‌فرض نود)",
           esc("\n".join(policy["upstreams"])),
           "Saved rules sync to every gateway on its next "
           "heartbeat; each tenant gets its own upstream pool on "
           "the node, so panels sharing a node stay isolated."
           if en else
           "قوانین ذخیره‌شده در heartbeat بعدی به همهٔ گیت‌وی‌ها "
           "می‌رسد؛ هر نود منطقی روی نود pool آپ‌استریم جدا دارد "
           "تا پنل‌های هم‌نود از هم جدا بمانند.",
           "Save rules" if en else "ذخیرهٔ قوانین"))

    # --- REST API ---
    host = getattr(req, "host", "") or panel_domain(app) \
        or "panel.example.com"
    scheme = getattr(req, "scheme", "https") or "https"
    base = "%s://%s" % (scheme, host)
    if role == "admin":
        api_key = ensure_api_key(app, conn)
        key_html = ('<p><span class="mono" dir="ltr">%s</span></p>'
                    '<form method="post" '
                    'action="/admin/advanced/api-key-regen">%s'
                    '<button class="btn ghost small" type="submit"%s>'
                    '%s</button></form>'
                    % (esc(api_key), csrf_field(csrf),
                       confirm_attrs(
                           "The old API key stops working "
                           "immediately." if en else
                           "کلید قبلی بلافاصله از کار می‌افتد.",
                           "Regenerate API key?" if en else
                           "ساخت کلید API تازه؟",
                           "Regenerate" if en else "ساخت تازه",
                           danger=True),
                       "Regenerate key" if en else "تولید دوبارهٔ کلید"))
    else:
        key_html = ('<p class="muted">%s</p>' % (
            "Only the primary admin can see the API key." if en else
            "فقط مدیر اصلی کلید API را می‌بیند."))
    endpoints = "".join(
        '<p class="mono" dir="ltr">%s</p>' % esc(line) for line in (
            "GET /api/v1/status", "GET /api/v1/version",
            "GET /api/v1/docs", "GET /api/v1/openapi.json",
            "GET /api/v1/stats",
            "GET /api/v1/clients", "POST /api/v1/clients",
            "GET /api/v1/clients/{id}",
            "PUT /api/v1/clients/{id}",
            "DELETE /api/v1/clients/{id}",
            "POST /api/v1/clients/{id}/regenerate-token",
            "POST /api/v1/clients/{id}/reset-traffic",
            "GET /api/v1/policies", "POST /api/v1/policies",
            "POST /api/v1/cache/flush",
            "(same under /api/v2/*)"))
    curl = (
        "curl -H \"Authorization: Bearer YOUR_API_KEY\" \\\n"
        "  %s/api/v1/status\n"
        "curl -X POST -H \"Authorization: Bearer YOUR_API_KEY\" \\\n"
        "  -H \"Content-Type: application/json\" \\\n"
        "  -d '{\"username\":\"ali\",\"traffic_cap_gb\":50,"
        "\"expires_days\":30}' \\\n"
        "  %s/api/v1/clients" % (base, base))
    rest_card = (
        '<div class="card"><h2>REST API</h2>%s%s'
        '<pre class="mono" dir="ltr" style="white-space:pre-wrap">'
        '%s</pre><p class="muted small">%s</p></div>'
        % (key_html, endpoints, esc(curl),
           "Bearer key on the admin domain only. POST clients "
           "accepts username, node_id/tenant_id or gateway_id "
           "(default: first master node), customer, "
           "traffic_cap_gb/bytes, max_clients, expires_at/"
           "expires_days, registered_ips, custom_policies, "
           "download_enabled, note, traffic_reset_cycle. "
           "Full reference: GET /api/v1/docs." if en else
           "کلید Bearer فقط روی دامنهٔ ادمین کار می‌کند. ساخت "
           "کاربر: username و اختیاری node_id/tenant_id یا "
           "gateway_id (پیش‌فرض: اولین نود مستر)، customer، "
           "traffic_cap_gb/bytes، max_clients، "
           "expires_at/expires_days، registered_ips، "
           "custom_policies، download_enabled، note و "
           "traffic_reset_cycle. مرجع کامل: GET /api/v1/docs."))

    # --- panel admins ---
    sub_admins = conn.execute(
        "SELECT * FROM panel_admins ORDER BY created_at").fetchall()
    admin_rows = (
        '<tr><td><b>%s</b></td><td>admin</td><td>%s</td><td></td></tr>'
        % (esc(app.admin_username(conn)),
           "primary" if en else "مدیر اصلی"))
    for sub in sub_admins:
        if role == "admin":
            role_options = "".join(
                '<option value="%s"%s>%s</option>'
                % (r, " selected" if sub["role"] == r else "", r)
                for r in PANEL_ROLES)
            actions = (
                '<form method="post" action="/admin/advanced/admins">'
                '%s<input type="hidden" name="action" value="update">'
                '<input type="hidden" name="admin_id" value="%s">'
                '<select name="role">%s</select> '
                '<label class="check"><input type="checkbox" '
                'name="enabled"%s> %s</label> '
                '<input type="password" name="password" '
                'placeholder="%s" autocomplete="new-password"> '
                '<button class="btn small" type="submit">%s</button>'
                '</form>'
                '<form method="post" action="/admin/advanced/admins">'
                '%s<input type="hidden" name="action" value="delete">'
                '<input type="hidden" name="admin_id" value="%s">'
                '<button class="btn danger small" type="submit"%s>%s'
                '</button></form>'
                % (csrf_field(csrf), esc(sub["id"]), role_options,
                   " checked" if sub["enabled"] else "",
                   "enabled" if en else "فعال",
                   "new password (optional)" if en else
                   "رمز تازه (اختیاری)",
                   "Save" if en else "ذخیره",
                   csrf_field(csrf), esc(sub["id"]),
                   confirm_attrs(
                       "This admin is deleted and signed out."
                       if en else
                       "این مدیر حذف و از نشستش خارج می‌شود.",
                       "Delete admin?" if en else "حذف مدیر؟",
                       "Delete" if en else "حذف", danger=True),
                   "Delete" if en else "حذف"))
        else:
            actions = ""
        admin_rows += (
            '<tr><td><b>%s</b></td><td>%s</td><td>%s</td>'
            '<td class="actions-cell">%s</td></tr>'
            % (esc(sub["username"]), esc(sub["role"]),
               ("enabled" if en else "فعال") if sub["enabled"]
               else ("disabled" if en else "غیرفعال"), actions))
    create_admin = ""
    if role == "admin":
        create_admin = (
            '<form method="post" action="/admin/advanced/admins">%s'
            '<input type="hidden" name="action" value="create">'
            '<div class="grid">'
            '<div><label>%s</label><input type="text" name="username" '
            'dir="ltr" required maxlength="64"></div>'
            '<div><label>%s</label><input type="password" '
            'name="password" required autocomplete="new-password">'
            '</div>'
            '<div><label>%s</label><select name="role">'
            '<option value="admin">admin</option>'
            '<option value="operator">operator</option>'
            '<option value="viewer" selected>viewer</option>'
            '</select></div></div>'
            '<div class="form-foot"><button class="btn" type="submit">'
            '%s</button></div></form>'
            % (csrf_field(csrf), t(lang, "username"),
               t(lang, "password"),
               "Role" if en else "نقش",
               "Create admin" if en else "ساخت مدیر"))
    admins_card = (
        '<div class="card"><h2>%s</h2>'
        '<div class="table-wrap"><table class="responsive"><thead>'
        '<tr><th>%s</th><th>%s</th><th>%s</th><th></th></tr></thead>'
        '<tbody>%s</tbody></table></div>%s'
        '<p class="muted small">%s</p></div>'
        % ("Panel admins & roles" if en else "مدیران پنل و نقش‌ها",
           t(lang, "username"), "Role" if en else "نقش",
           "Status" if en else "وضعیت", admin_rows, create_admin,
           "viewer is read-only; operator cannot open settings, "
           "backup, update, the API key or admin management; the "
           "primary admin is always admin." if en else
           "viewer فقط خواندن است؛ operator به تنظیمات، بکاپ، "
           "آپدیت، کلید API و مدیریت مدیران دسترسی ندارد؛ مدیر "
           "اصلی همیشه admin است."))

    # --- security: idle timeout + lockout unlock ---
    failures = conn.execute(
        "SELECT ip, COUNT(*) AS c, MAX(ts) AS last_ts FROM attempts "
        "WHERE kind='login' AND success=0 AND ts>=? GROUP BY ip "
        "ORDER BY c DESC LIMIT 20", (now - 86400,)).fetchall()
    failure_rows = "".join(
        '<tr><td class="mono">%s</td><td>%d</td><td>%s</td>'
        '<td><form method="post" '
        'action="/admin/advanced/unlock-lockout">%s'
        '<input type="hidden" name="ip" value="%s">'
        '<button class="btn ghost small" type="submit">%s</button>'
        '</form></td></tr>'
        % (esc(row["ip"]), row["c"], fmt_ts(row["last_ts"]),
           csrf_field(csrf), esc(row["ip"]),
           "Unlock" if en else "بازکردن قفل")
        for row in failures)
    security_card = (
        '<div class="card"><h2>%s</h2>'
        '<form method="post" action="/admin/advanced/security">%s'
        '<label>%s</label>'
        '<input type="number" name="session_idle_minutes" min="0" '
        'max="10080" value="%d">'
        '<div class="form-foot"><button class="btn" type="submit">%s'
        '</button></div></form>'
        '<h3>%s</h3>%s'
        '<form method="post" action="/admin/advanced/unlock-lockout">'
        '%s<button class="btn ghost small" type="submit">%s</button>'
        '</form></div>'
        % ("Session & login lockout" if en else "نشست و قفل ورود",
           csrf_field(csrf),
           "Idle session timeout (minutes, 0 = off)" if en else
           "مهلت بی‌کاری نشست (دقیقه، ۰ = خاموش)",
           session_idle_minutes(conn),
           "Save" if en else "ذخیره",
           "Failed logins (24h)" if en else "ورودهای ناموفق (۲۴ ساعت)",
           ('<div class="table-wrap"><table class="responsive">'
            '<tbody>%s</tbody></table></div>' % failure_rows)
           if failure_rows else
           '<p class="muted">%s</p>' % (
               "None." if en else "موردی نیست."),
           csrf_field(csrf),
           "Unlock all" if en else "بازکردن قفل همه"))

    # --- branding + subscription portal ---
    branding = master_branding(conn)
    branding_card = (
        '<div class="card"><h2>%s</h2>'
        '<form method="post" action="/admin/advanced/branding">%s'
        '<label>%s</label>'
        '<input type="text" name="master_slogan" maxlength="120" '
        'value="%s">'
        '<label>%s</label>%s'
        '<input type="file" accept="image/png,image/jpeg,image/webp" '
        'onchange="var f=this.files[0];if(!f)return;'
        'if(f.size&gt;200*1024){alert(\'200KB\');return}'
        'var r=new FileReader();r.onload=function(){'
        'document.getElementById(\'master-logo-data\').value='
        'r.result};r.readAsDataURL(f);">'
        '<input type="hidden" name="master_logo_data" '
        'id="master-logo-data">'
        '<label class="check"><input type="checkbox" '
        'name="master_logo_remove" value="1"><span>%s</span></label>'
        '<p class="muted small">%s</p>'
        '<div class="form-foot"><button class="btn" type="submit">%s'
        '</button></div></form></div>'
        % ("Master slogan & logo" if en else "شعار و لوگوی مستر",
           csrf_field(csrf),
           "Slogan" if en else "شعار", esc(branding["slogan"]),
           "Logo (PNG/JPEG/WebP, max 200 KB)" if en else
           "لوگو (PNG/JPEG/WebP، حداکثر ۲۰۰ کیلوبایت)",
           ('<img alt="" src="%s" style="max-width:120px;'
            'max-height:80px;display:block">' % esc(branding["logo"]))
           if branding["logo"] else "",
           "Remove logo" if en else "حذف لوگو",
           "Shown on the landing page, sign-in and the default "
           "subscription page." if en else
           "در لندینگ، صفحهٔ ورود و صفحهٔ اشتراک پیش‌فرض نمایش "
           "داده می‌شود.",
           "Save branding" if en else "ذخیرهٔ برند"))
    portal = sub_portal_settings(conn)
    portal_card = (
        '<div class="card"><h2>%s</h2>'
        '<form method="post" action="/admin/advanced/portal">%s'
        '<label class="check"><input type="checkbox" '
        'name="sub_portal_enabled"%s> %s</label>'
        '<label>%s</label>'
        '<input type="text" name="sub_portal_title" maxlength="80" '
        'value="%s">'
        '<p class="muted small">%s</p>'
        '<div class="form-foot"><button class="btn" type="submit">%s'
        '</button></div></form></div>'
        % ("Subscription portal" if en else "پورتال اشتراک",
           csrf_field(csrf),
           " checked" if portal["enabled"] else "",
           "Portal enabled" if en else "پورتال فعال",
           "Portal title" if en else "عنوان پورتال",
           esc(portal["title"]),
           "Disabled means /sub/… and /api/sub/… answer 404."
           if en else
           "غیرفعال یعنی ‎/sub/…‎ و ‎/api/sub/…‎ پاسخ 404 می‌دهند.",
           "Save portal" if en else "ذخیرهٔ پورتال"))

    # --- connection guide per node ---
    guide_forms = ""
    for gw in gateways:
        primary, secondary = gateway_dns_pair(gw)
        doh = gw["guide_doh_url"] or (
            "https://%s/dns-query" % gw["domain"]
            if gw["domain"] else "")
        guide_forms += (
            '<form method="post" action="/admin/advanced/guide/%s">%s'
            '<h3>%s</h3><div class="grid2">'
            '<div><label>Primary DNS</label>'
            '<input type="text" name="guide_primary" dir="ltr" '
            'value="%s"></div>'
            '<div><label>Secondary DNS</label>'
            '<input type="text" name="guide_secondary" dir="ltr" '
            'value="%s"></div>'
            '<div><label>DoH URL</label>'
            '<input type="text" name="guide_doh_url" dir="ltr" '
            'value="%s" placeholder="https://…/dns-query"></div>'
            '<div><label>%s</label>'
            '<input type="text" name="guide_public_ip" dir="ltr" '
            'value="%s"></div></div>'
            '<div class="form-foot"><button class="btn ghost small" '
            'type="submit">%s</button></div></form>'
            % (esc(gw["id"]), csrf_field(csrf), esc(gw["name"]),
               esc(gw["guide_primary"] or primary),
               esc(gw["guide_secondary"] or secondary),
               esc(doh),
               "Public IP" if en else "IP عمومی",
               esc(gw["guide_public_ip"] or gw["server_ip"]
                   or gw["last_reported_ip"] or ""),
               "Save guide" if en else "ذخیرهٔ راهنما"))
    steps = (
        "<ol><li>Android: Settings → Network → Private DNS → "
        "hostname, or Wi-Fi DNS = Primary/Secondary.</li>"
        "<li>iOS: Wi-Fi → Configure DNS → Manual → Primary/"
        "Secondary (DoH via a profile/app).</li>"
        "<li>Windows: Settings → Network → DNS server assignment "
        "→ Manual → Primary/Secondary, DoH template if offered.</li>"
        "<li>Router/console: DNS 1 = Primary, DNS 2 = Secondary.</li>"
        "<li>Register the device IP from the subscription link "
        "first, then test a game.</li></ol>" if en else
        "<ol><li>اندروید: تنظیمات ← شبکه ← DNS خصوصی ← نام میزبان، "
        "یا DNS وای‌فای = Primary/Secondary.</li>"
        "<li>iOS: وای‌فای ← Configure DNS ← Manual ← "
        "Primary/Secondary (DoH با پروفایل/اپ).</li>"
        "<li>ویندوز: تنظیمات ← شبکه ← DNS ← دستی ← "
        "Primary/Secondary و قالب DoH اگر بود.</li>"
        "<li>مودم/کنسول: DNS 1 = Primary و DNS 2 = Secondary.</li>"
        "<li>اول IP دستگاه را از لینک اشتراک ثبت کنید، بعد بازی "
        "را تست کنید.</li></ol>")
    guide_card = (
        '<div class="card"><h2>%s</h2>%s%s</div>'
        % ("Admin connection guide" if en else "راهنمای اتصال ادمین",
           guide_forms or ('<div class="empty">%s</div>' % (
               "No node yet." if en else "هنوز نودی نیست.")),
           steps))

    # --- event log (node_events + login attempts, searchable) ---
    q = (query.get("q") or "").strip()
    event_filter = (query.get("event") or "").strip()
    like = "%%%s%%" % q
    event_rows_data = conn.execute(
        "SELECT e.*, g.name AS gateway_name FROM node_events e "
        "LEFT JOIN gateways g ON g.id=e.gateway_id "
        "WHERE (?='' OR e.event LIKE ? OR e.detail LIKE ? "
        "OR e.ip LIKE ? OR g.name LIKE ?) "
        "AND (?='' OR e.event=?) ORDER BY e.id DESC LIMIT 100",
        (q, like, like, like, like, event_filter,
         event_filter)).fetchall()
    attempt_rows_data = conn.execute(
        "SELECT * FROM attempts WHERE (?='' OR kind LIKE ? "
        "OR ip LIKE ?) ORDER BY id DESC LIMIT 50",
        (q, like, like)).fetchall()
    event_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td class="mono">%s</td>'
        '<td>%s</td><td class="mono">%s</td></tr>'
        % (fmt_ts(row["ts"]), esc(row["gateway_name"] or "—"),
           esc(row["event"]), esc(row["detail"]), esc(row["ip"]))
        for row in event_rows_data)
    attempt_rows = "".join(
        '<tr><td>%s</td><td class="mono">%s</td>'
        '<td class="mono">%s</td><td>%s</td></tr>'
        % (fmt_ts(row["ts"]), esc(row["kind"]), esc(row["ip"]),
           ("ok" if row["success"] else
            ("failed" if en else "ناموفق")))
        for row in attempt_rows_data)
    events_card = (
        '<div class="card"><h2>%s</h2>'
        '<form method="get" action="/admin/settings" class="toolbar">'
        '<input type="hidden" name="tab" value="advanced">'
        '<input type="text" name="q" value="%s" placeholder="%s">'
        '<input type="text" name="event" value="%s" placeholder="%s">'
        '<button class="btn ghost small" type="submit">%s</button>'
        '</form>%s%s</div>'
        % ("Event log" if en else "لاگ رویدادها",
           esc(q), "Search…" if en else "جست‌وجو…",
           esc(event_filter),
           "event filter" if en else "فیلتر رویداد",
           "Search" if en else "جست‌وجو",
           ('<div class="table-wrap"><table class="responsive">'
            '<tbody>%s</tbody></table></div>' % event_rows)
           if event_rows else
           '<p class="muted">%s</p>' % (
               "No events." if en else "رویدادی نیست."),
           ('<h3>%s</h3><div class="table-wrap">'
            '<table class="responsive"><tbody>%s</tbody></table>'
            '</div>' % (("Attempts" if en else "تلاش‌ها"),
                        attempt_rows)) if attempt_rows else ""))

    # --- cache clear + auto update ---
    auto_update = get_bool_setting(conn, "auto_update_enabled", False)
    ops_card = (
        '<div class="card"><h2>%s</h2>'
        '<form method="post" action="/admin/advanced/cache-clear">%s'
        '<button class="btn ghost" type="submit">%s</button></form>'
        '<p class="muted small">%s</p>'
        '<form method="post" action="/admin/update">%s'
        '<label class="check"><input type="checkbox" '
        'name="auto_update_enabled"%s> %s</label> '
        '<button class="btn ghost small" type="submit" name="action" '
        'value="auto-toggle">%s</button></form>'
        '<p class="muted small">%s</p></div>'
        % ("Node cache & panel update" if en else
           "کش نودها و آپدیت پنل",
           csrf_field(csrf),
           "Clear node caches" if en else "خالی‌کردن کش نودها",
           "Bumps every gateway config; nodes flush their DNS "
           "cache when the new config applies on the next "
           "heartbeat." if en else
           "کانفیگ همهٔ گیت‌وی‌ها bump می‌شود؛ نودها با اعمال "
           "کانفیگ تازه در heartbeat بعدی کش DNS را خالی می‌کنند.",
           csrf_field(csrf),
           " checked" if auto_update else "",
           "Automatic panel update" if en else "آپدیت خودکار پنل",
           "Save" if en else "ذخیره",
           "Checked periodically; installs only the official "
           "checksum-verified release, with rollback backup. "
           "Manual rollback lives on the Update tab." if en else
           "دوره‌ای بررسی می‌شود؛ فقط ریلیز رسمی با چک‌سام نصب "
           "می‌شود و بکاپ برگشت دارد. برگشت دستی در تب آپدیت است."))

    api_card = (
        '<div class="card"><h2>API</h2>'
        '<p class="mono">POST /api/node/join</p>'
        '<p class="mono">POST /api/node/heartbeat</p>'
        '<p>%s</p><p class="mono">curl -fsSL '
        'https://github.com/RMDxRambod/RMD-Panel/releases/latest/'
        'download/install-rmd-node.sh | sudo bash -s -- install</p>'
        '<p class="muted small">%s</p></div>'
        % ("Node connection guide: create a node in Servers, copy its "
           "one-time join code, run the installer on the node server, "
           "enter this panel address and the code, then approve it here."
           if en else
           "راهنمای اتصال نود: در سرورها نود بساز، کد یک‌بارمصرفش را "
           "کپی کن، نصب‌کننده را روی سرور نود بزن، آدرس همین پنل و کد "
           "را بده و بعد اینجا تأییدش کن.",
           "The DNS engine, live queries and DoH run on the node/server "
           "itself, not on shared hosting." if en else
           "موتور DNS، کوئری زنده و DoH روی خود نود/سرور اجرا می‌شوند، "
           "نه روی هاست اشتراکی."))
    return (nodes_card + stats_card + diagnostics_card + games_card
            + plan_rules_card + rules_card + rest_card + admins_card
            + security_card + branding_card + portal_card + guide_card
            + events_card + ops_card + api_card)


def handle_advanced_action(app, req, conn, action, gateway_id=""):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    now = app.now()
    form = req.form
    back = "/admin/settings?tab=advanced&msg="
    if action == "admins":
        sub_action = (form.get("action") or "").strip()
        if sub_action == "create":
            username = (form.get("username") or "").strip()
            password = form.get("password", "")
            role = (form.get("role") or "viewer").strip()
            if not re.match(r"^[A-Za-z0-9_.\-]{2,64}$", username):
                return _advanced_error(req, (
                    "Username must be 2-64 letters/digits/._-."
                    if en else
                    "نام کاربری باید ۲ تا ۶۴ نویسهٔ حرف/عدد/._- باشد."))
            if username.lower() == app.admin_username(conn).lower():
                return _advanced_error(req, (
                    "That is the primary admin username." if en else
                    "این نام کاربری مدیر اصلی است."))
            if role not in PANEL_ROLES:
                return _advanced_error(req, (
                    "Role is not valid." if en else "نقش معتبر نیست."))
            if len(password) < 10:
                return _advanced_error(req, (
                    "Password must be at least 10 characters."
                    if en else "رمز باید حداقل ۱۰ نویسه باشد."))
            try:
                conn.execute(
                    "INSERT INTO panel_admins(id,username,"
                    "password_hash,role,enabled,created_at,updated_at) "
                    "VALUES(?,?,?,?,1,?,?)",
                    (str(uuid.uuid4()), username,
                     hash_password(password), role, now, now))
            except sqlite3.IntegrityError:
                conn.rollback()
                return _advanced_error(req, (
                    "That username already exists." if en else
                    "این نام کاربری قبلاً هست."))
            conn.commit()
            return redirect(req, back + "admin_saved")
        sub = conn.execute(
            "SELECT * FROM panel_admins WHERE id=?",
            ((form.get("admin_id") or "").strip(),)).fetchone()
        if sub is None:
            return _advanced_error(req, (
                "Admin not found." if en else "مدیر پیدا نشد."), 404)
        if sub_action == "delete":
            conn.execute("DELETE FROM panel_admins WHERE id=?",
                         (sub["id"],))
            conn.execute(
                "DELETE FROM sessions WHERE username=? COLLATE NOCASE",
                (sub["username"],))
            conn.commit()
            return redirect(req, back + "admin_saved")
        if sub_action == "update":
            role = (form.get("role") or "viewer").strip()
            if role not in PANEL_ROLES:
                return _advanced_error(req, (
                    "Role is not valid." if en else "نقش معتبر نیست."))
            enabled = 1 if form.get("enabled") else 0
            password = form.get("password", "")
            if password and len(password) < 10:
                return _advanced_error(req, (
                    "Password must be at least 10 characters."
                    if en else "رمز باید حداقل ۱۰ نویسه باشد."))
            conn.execute(
                "UPDATE panel_admins SET role=?,enabled=?,"
                "password_hash=CASE WHEN ?<>'' THEN ? "
                "ELSE password_hash END,updated_at=? WHERE id=?",
                (role, enabled, password,
                 hash_password(password) if password else "",
                 now, sub["id"]))
            if not enabled or password:
                conn.execute(
                    "DELETE FROM sessions WHERE username=? "
                    "COLLATE NOCASE", (sub["username"],))
            conn.commit()
            return redirect(req, back + "admin_saved")
        return _advanced_error(req, (
            "Invalid action." if en else "عملیات نامعتبر."), 404)
    if action == "api-key-regen":
        regenerate_api_key(app, conn)
        return redirect(req, back + "api_key_regenerated")
    if action == "unlock-lockout":
        ip = (form.get("ip") or "").strip()
        if ip:
            if not valid_ip(ip):
                return _advanced_error(req, (
                    "IP is not valid." if en else "IP معتبر نیست."))
            conn.execute(
                "DELETE FROM attempts WHERE kind='login' AND ip=? "
                "AND success=0", (normalize_ip(ip),))
        else:
            conn.execute(
                "DELETE FROM attempts WHERE kind='login' "
                "AND success=0")
        conn.commit()
        return redirect(req, back + "lockout_unlocked")
    if action == "security":
        try:
            idle = int(form.get("session_idle_minutes") or 0)
        except ValueError:
            return _advanced_error(req, (
                "Idle timeout must be a number." if en else
                "مهلت بی‌کاری باید عدد باشد."))
        if not 0 <= idle <= 10080:
            return _advanced_error(req, (
                "Idle timeout must be 0-10080 minutes." if en else
                "مهلت بی‌کاری باید بین ۰ تا ۱۰۰۸۰ دقیقه باشد."))
        set_setting(conn, "session_idle_minutes", idle)
        conn.commit()
        return redirect(req, back + "advanced_saved")
    if action == "branding":
        slogan = (form.get("master_slogan") or "").strip()[:120]
        logo_data = (form.get("master_logo_data") or "").strip()
        if logo_data:
            ok, error = validate_logo_data(logo_data)
            if not ok:
                return _advanced_error(req, (
                    error if en else
                    "لوگو معتبر نیست؛ PNG/JPEG/WebP حداکثر ۲۰۰ "
                    "کیلوبایت با محتوای واقعی عکس لازم است."))
            set_setting(conn, "master_logo_data", logo_data)
        elif form.get("master_logo_remove"):
            set_setting(conn, "master_logo_data", "")
        set_setting(conn, "master_slogan", slogan)
        conn.commit()
        return redirect(req, back + "advanced_saved")
    if action == "portal":
        set_setting(conn, "sub_portal_enabled",
                    "1" if form.get("sub_portal_enabled") else "0")
        set_setting(conn, "sub_portal_title",
                    (form.get("sub_portal_title") or "").strip()[:80])
        conn.commit()
        return redirect(req, back + "advanced_saved")
    if action == "rules":
        blocked, bad = parse_domain_list(
            form.get("custom_blocked_domains", ""))
        if blocked is None:
            return _advanced_error(req, (
                "Blocked domain is not valid: %s" % bad if en else
                "دامنهٔ مسدود معتبر نیست: %s" % bad))
        direct, bad = parse_domain_list(
            form.get("custom_direct_domains", ""))
        if direct is None:
            return _advanced_error(req, (
                "Direct domain is not valid: %s" % bad if en else
                "دامنهٔ مستقیم معتبر نیست: %s" % bad))
        upstreams, bad = parse_upstream_list(
            form.get("node_upstreams", ""))
        if upstreams is None:
            return _advanced_error(req, (
                "Upstream must be a public IP on port 53: %s" % bad
                if en else
                "آپ‌استریم باید IP عمومی با پورت ۵۳ باشد: %s" % bad))
        try:
            qps = int(form.get("rate_limit_qps") or 0)
        except ValueError:
            return _advanced_error(req, (
                "Rate limit must be a number." if en else
                "محدودیت نرخ باید عدد باشد."))
        if not 0 <= qps <= 100000:
            return _advanced_error(req, (
                "Rate limit must be 0-100000." if en else
                "محدودیت نرخ باید بین ۰ تا ۱۰۰۰۰۰ باشد."))
        set_setting(conn, "custom_blocked_domains",
                    "\n".join(blocked))
        set_setting(conn, "custom_direct_domains", "\n".join(direct))
        set_setting(conn, "access_allow_all",
                    "1" if form.get("access_allow_all") else "0")
        set_setting(conn, "rate_limit_qps", qps)
        set_setting(conn, "node_upstreams", "\n".join(upstreams))
        for gateway in conn.execute("SELECT id FROM gateways").fetchall():
            bump_gateway_config(conn, gateway["id"], now)
        conn.commit()
        return redirect(req, back + "advanced_saved")
    if action == "cache-clear":
        for gateway in conn.execute("SELECT id FROM gateways").fetchall():
            conn.execute(
                "UPDATE gateways SET cache_flush_seq="
                "cache_flush_seq+1 WHERE id=?", (gateway["id"],))
            bump_gateway_config(conn, gateway["id"], now)
            log_node_event(conn, gateway["id"], "cache_clear_requested",
                           "applies on next heartbeat", req.ip, now)
        conn.commit()
        return redirect(req, back + "cache_cleared")
    if action == "guide":
        gateway = get_gateway(conn, gateway_id)
        if gateway is None:
            return _advanced_error(req, (
                "Node not found." if en else "نود پیدا نشد."), 404)
        values = {}
        for field in ("guide_primary", "guide_secondary"):
            value = (form.get(field) or "").strip()
            if value and not valid_ip(value) \
                    and not valid_domain(value.lower()):
                return _advanced_error(req, (
                    "DNS value is not a valid IP/domain: %s" % value
                    if en else
                    "مقدار DNS معتبر نیست: %s" % value))
            values[field] = value
        doh = (form.get("guide_doh_url") or "").strip()
        if doh:
            parsed = urllib.parse.urlparse(doh)
            if parsed.scheme != "https" or not parsed.hostname \
                    or not valid_domain(parsed.hostname):
                return _advanced_error(req, (
                    "DoH URL must be https://host/…" if en else
                    "آدرس DoH باید https://host/… باشد."))
        public_ip = (form.get("guide_public_ip") or "").strip()
        if public_ip and not valid_ip(public_ip):
            return _advanced_error(req, (
                "Public IP is not valid." if en else
                "IP عمومی معتبر نیست."))
        conn.execute(
            "UPDATE gateways SET guide_primary=?,guide_secondary=?,"
            "guide_doh_url=?,guide_public_ip=?,updated_at=? WHERE id=?",
            (values["guide_primary"], values["guide_secondary"], doh,
             normalize_ip(public_ip) if public_ip else "", now,
             gateway_id))
        conn.commit()
        return redirect(req, back + "advanced_saved")
    return _advanced_error(req, (
        "Invalid action." if en else "عملیات نامعتبر."), 404)


def handle_backup_restore(app, req, conn):
    """Restore an uploaded central backup (plain JSON or encrypted).

    The file is read in the browser into a hidden field (same pattern
    as logo/banner pickers); the server only ever sees its text.
    """
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    if not req.form.get("confirm_restore"):
        return _advanced_error(req, (
            "Tick the confirmation to restore the backup." if en else
            "برای بازیابی بکاپ، تیک تأیید را بزنید."))
    raw = (req.form.get("backup_restore_data") or "").strip()
    if not raw:
        return _advanced_error(req, (
            "No backup file was selected." if en else
            "فایل بکاپ انتخاب نشده است."))
    if len(raw) > 15 * 1024 * 1024:
        return _advanced_error(req, (
            "Backup file is too large." if en else
            "حجم فایل بکاپ بیش از حد است."))
    try:
        parsed = json.loads(raw)
    except Exception:
        return _advanced_error(req, (
            "Backup file is not valid JSON." if en else
            "فایل بکاپ JSON معتبر نیست."))
    data = parsed
    if isinstance(parsed, dict) and parsed.get("format") in (
            "RMD-BACKUP-1", "RAMBOD-BACKUP-1"):
        plain = decrypt_backup(app, raw.encode("utf-8"))
        if plain is None:
            return _advanced_error(req, (
                "Encrypted backup could not be decrypted (wrong "
                "secret file or damaged file)." if en else
                "بکاپ رمزگذاری‌شده باز نشد (فایل اسرار اشتباه است "
                "یا فایل خراب شده)."))
        try:
            data = json.loads(plain.decode("utf-8"))
        except Exception:
            return _advanced_error(req, (
                "Decrypted backup is not valid JSON." if en else
                "بکاپ بازشده JSON معتبر نیست."))
    try:
        counts = restore_central_backup(app, conn, data)
    except Exception as exc:
        conn.rollback()
        return _advanced_error(req, (
            "Backup restore failed: %s" % exc if en else
            "بازیابی بکاپ انجام نشد: %s" % exc))
    conn.commit()
    set_setting(conn, "backup_last_status", "restored")
    set_setting(conn, "backup_last_error", "")
    conn.commit()
    return redirect(
        req, "/admin/settings?tab=backup&msg=backup_restored")



def handle_system(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    csrf = req.csrf_token()
    pending_orders = conn.execute(
        "SELECT COUNT(*) AS c FROM sales_orders WHERE status='pending'"
    ).fetchone()["c"]
    system_counts = {
        "gateways": conn.execute("SELECT COUNT(*) AS c FROM gateways").fetchone()["c"],
        "nodes": conn.execute("SELECT COUNT(*) AS c FROM nodes").fetchone()["c"],
        "users": conn.execute("SELECT COUNT(*) AS c FROM node_users").fetchone()["c"],
        "resellers": conn.execute("SELECT COUNT(*) AS c FROM resellers").fetchone()["c"],
    }
    neon = get_neon_color(conn)
    customer_neon = get_customer_neon_color(conn)
    swatches = "".join(
        '<button class="swatch" type="submit" name="preset" value="%s" '
        'style="background:%s" title="%s %s" aria-label="%s"></button>'
        % (color, color, esc(label), color, esc(label))
        for color, label in NEON_PRESETS)
    lockout = lockout_settings(conn)
    backup = load_backup_settings(app, conn)
    username = app.admin_username(conn)
    msg = req.query.get("msg", "")
    export_links = '<div class="link-list">%s</div>' % "".join(
        ('<a href="/admin/export/%s.%s">%s.%s</a>'
         % (kind, fmt, kind, fmt))
        for kind in ("sales_orders",)
        for fmt in ("csv", "json"))
    appearance = (
        '<div class="card"><h2>رنگ نئون</h2>'
        '<form method="post" action="/admin/settings/neon">%s'
        '<div class="grid">'
        '<div><label>انتخاب رنگ</label>'
        '<input type="color" id="neon-picker" value="%s"></div>'
        '<div><label>کد رنگ (‎#RRGGBB)</label>'
        '<input type="text" id="neon-text" name="neon_color" dir="ltr" '
        'value="%s" pattern="#[0-9a-fA-F]{6}"></div>'
        '<div><label>%s</label>'
        '<input type="color" name="customer_neon_color" value="%s"></div>'
        '</div>'
        '<label>رنگ‌های آماده</label><div class="swatches">%s</div>'
        '<div class="form-foot"><button class="btn" type="submit">'
        'ذخیره و اعمال رنگ نئون</button></div>'
        '</form>'
        '<script>(function(){var p=document.getElementById("neon-picker"),'
        't=document.getElementById("neon-text");'
        'function apply(v){document.documentElement.style.'
        'setProperty("--neon",v);}'
        'p.addEventListener("input",function(){t.value=p.value;'
        'apply(p.value);});'
        't.addEventListener("input",function(){'
        'if(/^#[0-9a-fA-F]{6}$/.test(t.value)){p.value=t.value;'
        'apply(t.value);}});})();</script>'
        '<p class="muted">رنگ نئون در تنظیمات پنل مستر ذخیره می‌شود و '
        'بلافاصله روی همین پنل اعمال می‌شود. %s</p></div>'
        % (csrf_field(csrf), neon, neon,
           "Default subscription-page neon" if en else
           "رنگ نئون پیش‌فرض صفحه اشتراک",
           customer_neon, swatches,
           "The default is used on subscription pages." if en else
           "این رنگ پیش‌فرض در صفحه‌های اشتراک استفاده می‌شود."))
    general = (
        '<form method="post" action="/admin/settings/general">%s'
        '<div class="card"><h2>%s</h2>'
        '<div class="grid2">'
        '<div><label>%s</label><select name="master_lang">'
        '<option value="en"%s>English</option>'
        '<option value="fa"%s>فارسی</option></select></div>'
        '<div><label>%s</label>'
        '<input type="number" name="session_days" min="1" max="3650" '
        'value="%d"></div></div>'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="text" name="reseller_domain" dir="ltr" '
        'value="%s" placeholder="reseller.example.com"></div>'
        '<div><p class="muted small">%s</p></div></div>'
        '<details class="advanced"><summary>%s</summary>'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="number" name="lockout_max_failures" min="1" '
        'max="1000" value="%d"></div>'
        '<div><label>%s</label>'
        '<input type="number" name="lockout_window_minutes" min="1" '
        'value="%d"></div>'
        '<div><label>%s</label>'
        '<input type="number" name="lockout_minutes" min="1" value="%d">'
        '</div>'
        '<div><label>%s</label>'
        '<input type="number" name="heartbeat_lost_minutes" min="1" '
        'value="%d"></div>'
        '<div><label>%s</label>'
        '<input type="number" name="node_usage_alert_gb" min="1" '
        'value="%d"></div>'
        '<div><label>%s</label>'
        '<input type="number" name="session_idle_minutes" min="0" '
        'max="10080" value="%d"></div></div>'
        '<p class="muted small">%s</p></details></div>'
        '<div class="form-foot"><button class="btn" type="submit">%s'
        '</button></div></form>'
        % (csrf_field(csrf),
           "General" if en else "عمومی",
           "Default language" if en else "زبان پیش‌فرض",
           " selected" if master_lang(conn) == "en" else "",
           " selected" if master_lang(conn) == "fa" else "",
           "Session lifetime (days)" if en else
           "عمر نشست (روز)",
           get_int_setting(conn, "session_days", DEFAULT_SESSION_DAYS,
                           1, 3650),
           "Reseller sign-in domain" if en else
           "دامنه ورود نماینده‌ها",
           esc(reseller_domain(app, conn)),
           ("Resellers sign in only on this domain; the admin panel "
            "stays on its own domain. Point the subdomain at this "
            "same app (same document root) before saving a new one."
            if en else
            "نماینده‌ها فقط از این دامنه وارد می‌شوند و پنل مدیر روی "
            "دامنه خودش می‌ماند. قبل از ذخیره دامنه تازه، ساب‌دامین "
            "را به همین برنامه وصل کنید."),
           "Security" if en else "امنیت",
           "Login lockout: max failed attempts" if en else
           "قفل ورود: حداکثر تلاش ناموفق",
           lockout["max_failures"],
           "Login lockout: window (minutes)" if en else
           "قفل ورود: بازهٔ شمارش (دقیقه)",
           lockout["window_minutes"],
           "Login lockout: lock duration (minutes)" if en else
           "قفل ورود: مدت قفل (دقیقه)",
           lockout["lockout_minutes"],
           "Heartbeat-lost alert after (minutes)" if en else
           "هشدار قطع اتصال خودکار پس از (دقیقه)",
           get_int_setting(conn, "heartbeat_lost_minutes",
                           DEFAULT_HEARTBEAT_LOST_MINUTES, 1, 10080),
           "Node usage alert after (GB)" if en else
           "هشدار مصرف نود پس از (گیگابایت)",
           get_int_setting(conn, "node_usage_alert_gb", 500, 1, 1000000),
           "Idle session timeout (minutes, 0 = off)" if en else
           "مهلت بی‌کاری نشست (دقیقه، ۰ = خاموش)",
           session_idle_minutes(conn),
           "The lockout protects panel sign-in attempts." if en else
           "قفل برای محافظت از تلاش‌های ورود به پنل است.",
           "Save settings" if en else "ذخیره تنظیمات"))
    totp_on = totp_enabled(conn)
    if getattr(req, "admin_primary", True):
        if totp_on:
            totp_html = (
                '<div class="card-foot"><p><span class="badge '
                'b-active">%s</span></p>'
                '<form method="post" '
                'action="/admin/settings/totp/disable">%s'
                '<div class="grid2">'
                '<div><label>%s</label>'
                '<input type="password" name="current_password" '
                'autocomplete="current-password" required></div>'
                '<div><label>%s</label>'
                '<input type="text" name="totp_code" dir="ltr" '
                'inputmode="numeric" autocomplete="one-time-code" '
                'required></div></div>'
                '<div class="form-foot"><button class="btn danger '
                'small" type="submit">%s</button></div></form></div>'
                % ("Two-factor login is on" if en else
                   "ورود دومرحله‌ای فعال است",
                   csrf_field(csrf),
                   "Current password" if en else "رمز فعلی",
                   t(lang, "totp_code"),
                   "Disable 2FA" if en else "غیرفعال‌کردن 2FA"))
        else:
            totp_html = (
                '<div class="card-foot"><p class="muted small">%s</p>'
                '<form method="post" '
                'action="/admin/settings/totp/setup">%s'
                '<button class="btn ghost small" type="submit">%s'
                '</button></form></div>'
                % ("Two-factor login (TOTP) is off. Enrol an "
                   "authenticator app to require a one-time code "
                   "at sign-in." if en else
                   "ورود دومرحله‌ای (TOTP) خاموش است. برای لازم‌شدن "
                   "کد یک‌بارمصرف هنگام ورود، اپ احراز هویت را "
                   "ثبت کنید.",
                   csrf_field(csrf),
                   "Set up 2FA" if en else "راه‌اندازی 2FA"))
    else:
        totp_html = ""
    account = (
        '<div class="card"><h2>%s</h2>'
        '<form method="post" action="/admin/settings/account">%s'
        '<div class="grid">'
        '<div><label>%s</label>'
        '<input type="text" name="username" dir="ltr" value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="password" name="current_password" '
        'autocomplete="current-password"></div>'
        '<div><label>%s</label>'
        '<input type="password" name="new_password" '
        'autocomplete="new-password"></div>'
        '<div><label>%s</label>'
        '<input type="password" name="new_password2" '
        'autocomplete="new-password"></div>'
        '</div><p class="muted small">%s</p>'
        '<div class="form-foot"><button class="btn" type="submit">%s'
        '</button></div></form>'
        '<div class="card-foot">'
        '<form method="post" action="/admin/settings/revoke-sessions">%s'
        '<button class="btn danger small" type="submit"%s>%s</button>'
        '</form>'
        '</div></div>'
        % ("Login account" if en else "حساب ورود",
           csrf_field(csrf), t(lang, "username"), esc(username),
           "Current password (required to change)" if en else
           "رمز فعلی (برای تغییر لازم است)",
           "New password (empty = unchanged)" if en else
           "رمز جدید (خالی = بدون تغییر)",
           "Repeat new password" if en else "تکرار رمز جدید",
           "Login works from anywhere with username + password. "
           "Sessions stay signed in for the configured lifetime."
           if en else
           "ورود از هرجا با نام کاربری و رمز است. نشست تا پایان عمر "
           "تنظیم‌شده وارد می‌ماند.",
           "Save account" if en else "ذخیره حساب",
           csrf_field(csrf),
           confirm_attrs(
               "Every signed-in master-panel session is ended, "
               "including this one. You will have to log in again."
               if en else
               "همهٔ نشست‌های واردشدهٔ پنل مستر، از جمله همین "
               "نشست، بسته می‌شوند و باید دوباره وارد شوید.",
               "Revoke all sessions?" if en else
               "ابطال همهٔ نشست‌ها؟",
               "Revoke all sessions" if en else "ابطال همهٔ نشست‌ها",
               danger=True),
           "Revoke all sessions" if en else "ابطال همه نشست‌ها"))
    account = account[:-len("</div>")] + totp_html + "</div>"
    backup_section = (
        '<div class="card"><h2>%s</h2>'
        '<dl><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd>'
        '<dt>%s</dt><dd>%s</dd></dl>'
        '<form method="post" action="/admin/settings/backup">%s'
        '<label class="check"><input type="checkbox" '
        'name="backup_enabled"%s> %s</label>'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="password" name="backup_bot_token" dir="ltr" '
        'autocomplete="off" placeholder="%s"></div>'
        '<div><label>%s</label>'
        '<input type="text" name="backup_recipient_id" dir="ltr" '
        'value="%s"></div>'
        '<div><label>%s</label><select name="backup_schedule">'
        '<option value="manual"%s>%s</option>'
        '<option value="daily"%s>%s</option>'
        '<option value="weekly"%s>%s</option></select></div>'
        '</div>'
        '<label class="check"><input type="checkbox" '
        'name="backup_clear_token"> %s</label>'
        '<div class="form-foot"><button class="btn" type="submit">%s'
        '</button></div></form>'
        '<div class="card-foot">'
        '<form method="post" action="/admin/backup/send-telegram">%s'
        '<button class="btn ghost small" type="submit">%s</button></form>'
        '<a class="btn ghost small" href="/admin/backup/download">%s</a>'
        '<form method="post" action="/admin/backup/verify">%s'
        '<button class="btn ghost small" type="submit">%s</button></form>'
        '<form method="post" action="/admin/reminders/process">%s'
        '<button class="btn ghost small" type="submit">%s</button></form>'
        '</div><p class="muted small">%s</p></div>'
        % ("Backup bot & central backup" if en else
           "ربات بکاپ و بکاپ مرکزی",
           "Backup bot token" if en else "توکن ربات بکاپ",
           mask_secret(backup["token_set"], lang),
           "Last backup" if en else "آخرین بکاپ",
           fmt_ts(int(backup["last_sent_at"]))
           if backup["last_sent_at"].isdigit() else "—",
           "Last status" if en else "آخرین وضعیت",
           esc(backup["last_status"] or "—")
           + ((" — " + esc(backup["last_error"]))
              if backup["last_error"] else ""),
           csrf_field(csrf),
           " checked" if backup["enabled"] else "",
           "Scheduled backup enabled" if en else "بکاپ زمان‌بندی‌شده فعال",
           "Backup bot token (empty = unchanged)" if en else
           "توکن ربات بکاپ (خالی = بدون تغییر)",
           mask_secret(backup["token_set"], lang),
           "Backup recipient override (empty = Telegram manager)"
           if en else
           "گیرندهٔ جایگزین بکاپ (خالی = مدیر تلگرام)",
           esc(backup.get("recipient_override", "")),
           "Schedule" if en else "زمان‌بندی",
           " selected" if backup["schedule"] == "manual" else "",
           "Manual only" if en else "فقط دستی",
           " selected" if backup["schedule"] == "daily" else "",
           "Daily" if en else "روزانه",
           " selected" if backup["schedule"] == "weekly" else "",
           "Weekly" if en else "هفتگی",
           "Clear stored backup token" if en else
           "توکن بکاپ ذخیره‌شده پاک شود",
           "Save backup settings" if en else "ذخیره تنظیمات بکاپ",
           csrf_field(csrf),
           "Send encrypted backup to Telegram" if en else
           "ارسال بکاپ رمزگذاری‌شده به تلگرام",
           "Download encrypted backup" if en else
           "دانلود بکاپ رمزگذاری‌شده",
           csrf_field(csrf),
           "Verify backup restore" if en else "تست بازیابی بکاپ",
           csrf_field(csrf),
           "Check expiry reminders & alerts now" if en else
           "بررسی فوری یادآوری انقضا و هشدارها",
           "The backup is encrypted (RMD-BACKUP-1) and contains "
           "nodes/gateways, assigned users, resellers, "
           "themes and settings, including credential/password "
           "hashes and encrypted token blobs so restore keeps nodes "
           "connected — never plaintext secrets or the raw private "
           "key. Recovery needs the secret file/env outside the "
           "database (see README)." if en else
           "بکاپ رمزگذاری‌شده است (RMD-BACKUP-1) و "
           "نودها/سرورهای نود، کاربران، نماینده‌ها، تم‌ها و تنظیمات "
           "را با هش کلید اتصال/رمز و توکن‌های رمزگذاری‌شده دارد "
           "تا بازیابی نودها را وصل نگه دارد؛ بدون اسرار خام و "
           "کلید خصوصی. بازیابی به فایل/متغیر اسرار بیرون از "
           "دیتابیس نیاز دارد (README)."))
    plan_defs = get_plan_definitions(conn)
    plan_sections = ""
    for plan in PLANS:
        checks = "".join(
            '<label class="check"><input type="checkbox" '
            'name="plan_rule_%s" value="%s"%s> %s</label>'
            % (plan, key,
               " checked" if key in plan_defs.get(plan, []) else "",
               esc(label_en if en else label_fa))
            for key, label_en, label_fa in PLAN_POLICY_CATALOG)
        plan_sections += (
            '<details class="advanced"><summary>%s (%d)</summary>'
            '<div class="grid2">%s</div></details>'
            % (esc(plan_label(plan, lang)),
               len(plan_defs.get(plan, [])), checks))
    plan_rules_card = (
        '<div class="card"><h2>%s</h2>'
        '<form method="post" action="/admin/settings/plan-rules">%s'
        '%s<p class="muted small">%s</p>'
        '<div class="form-foot"><button class="btn" type="submit">%s'
        '</button></div></form></div>'
        % ("Plan rules (synced to nodes)" if en else
           "قوانین پلن‌ها (همگام به نودها)",
           csrf_field(csrf), plan_sections,
           "Categories per plan are synced to every node on its next "
           "heartbeat. AI, dev403, GeForce NOW, adblock and "
           "family-safe stay locked in every plan. Game downloads "
           "and updates are a per-user advanced setting (open by "
           "default), not a plan category." if en else
           "دسته‌های هر پلن در اتصال خودکار بعدی به همه نودها همگام "
           "می‌شود. AI، dev403، GeForce NOW، ادبلاک و "
           "FamilySafe در همه پلن‌ها قفل می‌مانند. دانلود و آپدیت "
           "بازی تنظیم پیشرفتهٔ هر کاربر است (پیش‌فرض باز)، نه "
           "دستهٔ پلن.",
           "Save plan rules" if en else "ذخیره قوانین پلن‌ها"))
    exports = (
        '<details class="advanced"><summary>%s</summary>%s'
        '<p><a href="/admin/export/backup.json">%s</a></p></details>'
        % ("Exports" if en else "خروجی‌ها", export_links,
           "Central backup JSON (unencrypted, no secrets)" if en else
           "بکاپ مرکزی JSON (بدون رمزگذاری، بدون اسرار)"))
    system = (
        '<div class="card"><h2>%s</h2>'
        '<dl><dt>%s</dt><dd>RMD PANEL</dd>'
        '<dt>%s</dt><dd class="mono">%s</dd>'
        '<dt>%s</dt><dd class="mono">%s</dd>'
        '<dt>%s</dt><dd>%s</dd>'
        '<dt>%s</dt><dd>%d</dd>'
        '<dt>%s</dt><dd>%d</dd>'
        '<dt>%s</dt><dd>%s</dd></dl></div>'
        % ("System" if en else "سیستم",
           "Panel" if en else "پنل",
           "Panel domain" if en else "دامنه پنل", panel_domain(app) or "—",
           "Database path" if en else "مسیر دیتابیس",
           esc(app.cfg["db_path"]),
           "Gateways / nodes / users / resellers" if en else
           "سرور نود / نود / کاربر / نماینده",
           "%d / %d / %d / %d" % (system_counts["gateways"],
               system_counts["nodes"], system_counts["users"],
               system_counts["resellers"]),
           "Sales orders awaiting approval" if en else
           "سفارش فروش در انتظار تأیید", pending_orders,
           "Node heartbeat interval (seconds)" if en else
           "فاصله اتصال خودکار نود (ثانیه)", HEARTBEAT_INTERVAL_SECONDS,
           "Server time" if en else "زمان سرور", fmt_ts(app.now())))
    tab = req.query.get("tab", "general")
    if tab not in ("general", "backup", "appearance", "update", "advanced"):
        tab = "general"
    if tab == "advanced":
        content = advanced_html(app, conn, lang, csrf, plan_rules_card, req=req, role=getattr(req, 'admin_role', 'admin')) + exports + system
    elif tab == "update":
        content = ('<div class="card"><h2>%s</h2>'
                   '<p>%s: <span class="mono">%s</span></p>'
                   '<form method="post" action="/admin/update">%s'
                   '<label class="check"><input type="checkbox" '
                   'name="auto_update_enabled"%s> %s</label> '
                   '<button class="btn ghost small" type="submit" '
                   'name="action" value="auto-toggle">%s</button>'
                   '</form>'
                   '<p><a class="btn" href="/admin/update">%s</a></p>'
                   '<p class="muted small">%s</p></div>'
                   % ("Panel update" if en else "آپدیت پنل",
                      "Current version" if en else "نسخه فعلی",
                      esc(PANEL_VERSION), csrf_field(csrf),
                      " checked" if get_bool_setting(
                          conn, "auto_update_enabled", False) else "",
                      "Automatic panel update" if en else
                      "آپدیت خودکار پنل",
                      "Save" if en else "ذخیره",
                      "Check and install update" if en else
                      "بررسی و نصب آپدیت",
                      "Manual rollback to the pre-update backup is "
                      "on the update page." if en else
                      "برگشت دستی به بکاپ قبل از آپدیت در صفحهٔ "
                      "آپدیت است."))
    elif tab == "appearance":
        content = appearance
    elif tab == "backup":
        restore_card = (
            '<div class="card"><h2>%s</h2>'
            '<form method="post" action="/admin/backup/restore">%s'
            '<label>%s</label>'
            '<input type="file" accept=".json,.enc,application/json" '
            'onchange="var f=this.files[0];if(!f)return;'
            'if(f.size&gt;15*1024*1024){alert(\'15MB\');return}'
            'var r=new FileReader();r.onload=function(){'
            'document.getElementById(\'backup-restore-data\').value='
            'r.result;document.getElementById('
            '\'backup-restore-name\').textContent=f.name};'
            'r.readAsText(f);">'
            '<input type="hidden" name="backup_restore_data" '
            'id="backup-restore-data">'
            '<p class="muted small" id="backup-restore-name"></p>'
            '<label class="check"><input type="checkbox" '
            'name="confirm_restore" value="1"> %s</label>'
            '<div class="form-foot"><button class="btn" '
            'type="submit">%s</button></div></form>'
            '<p class="muted small">%s</p></div>'
            % ("Restore central backup" if en else
               "بازیابی بکاپ مرکزی",
               csrf_field(csrf),
               "Backup file (JSON or encrypted .enc)" if en else
               "فایل بکاپ (JSON یا رمزگذاری‌شدهٔ ‎.enc‎)",
               "I confirm current data is merged/replaced by the "
               "backup" if en else
               "تأیید می‌کنم داده‌های فعلی با بکاپ جایگزین/ادغام شود",
               "Restore backup" if en else "بازیابی بکاپ",
               "Encrypted backups need the same secret file/env "
               "outside the database." if en else
               "بکاپ رمزگذاری‌شده به همان فایل/متغیر اسرار بیرون "
               "از دیتابیس نیاز دارد."))
        content = backup_section + restore_card + exports
    else:
        content = (general + plan_rules_card + account
                   + '<details class="advanced"><summary>%s</summary>%s%s'
                     '</details>' % (t(lang, "advanced"), exports, system))
    body = (settings_tabs(lang, tab)
            + (alert_html("ok", msg_text(req, msg))
               if msg in MSG_FA else "") + content)
    return respond(req, 200, page(req, t(lang, "settings"), body,
                                  authed=True, csrf=csrf))


def handle_neon_save(app, req, conn):
    candidate = (req.form.get("preset") or req.form.get("neon_color")
                 or "").strip()
    color = normalize_neon_color(candidate)
    if color is None:
        body = ('<div class="card"><h1>رنگ نئون</h1>%s'
                '<p><a href="/admin/settings?tab=appearance">بازگشت به تنظیمات</a></p></div>'
                % alert_html("err", "رنگ نئون معتبر نیست؛ قالب درست "
                                    "‎#RRGGBB است، مثل ‎#22d3ee."))
        return respond(req, 400, page(req, "رنگ نئون", body, authed=True,
                                      csrf=req.csrf_token()))
    set_setting(conn, "neon_color", color)
    customer_color = normalize_neon_color(
        req.form.get("customer_neon_color") or "")
    if customer_color:
        set_setting(conn, "customer_neon_color", customer_color)
    conn.commit()
    req.neon = color
    return redirect(req, "/admin/settings?tab=appearance&msg=neon_saved")


def _settings_error(req, message, status=400):
    lang = getattr(req, "lang", "en")
    body = ('<div class="card"><h1>%s</h1>%s'
            '<p><a href="/admin/settings">%s</a></p></div>'
            % (t(lang, "settings_system"), alert_html("err", message),
               t(lang, "back")))
    return respond(req, status, page(req, t(lang, "settings_system"),
                                     body, authed=True,
                                     csrf=req.csrf_token()))


def handle_plan_rules_settings(app, req, conn):
    lang = getattr(req, "lang", "en")
    raw = {}
    for plan in PLANS:
        raw[plan] = list(req.form_multi.get("plan_rule_" + plan, []))
    try:
        definitions = normalize_plan_definitions(raw)
    except ValueError as exc:
        return _settings_error(req, str(exc))
    set_setting(conn, "plan_rules_json",
                json.dumps(definitions, ensure_ascii=False))
    now = app.now()
    for gateway in conn.execute("SELECT id FROM gateways").fetchall():
        bump_gateway_config(conn, gateway["id"], now)
    conn.commit()
    return redirect(req, "/admin/settings?tab=general&msg=settings_saved")


def handle_general_settings(app, req, conn):
    lang = getattr(req, "lang", "en")
    form = req.form
    master_language = (form.get("master_lang") or "en").strip()
    if master_language not in LANGS:
        master_language = "en"
    try:
        values = {
            "session_days": int(form.get("session_days") or 0),
            "lockout_max_failures": int(
                form.get("lockout_max_failures") or 0),
            "lockout_window_minutes": int(
                form.get("lockout_window_minutes") or 0),
            "lockout_minutes": int(form.get("lockout_minutes") or 0),
            "heartbeat_lost_minutes": int(
                form.get("heartbeat_lost_minutes") or 0),
            "node_usage_alert_gb": int(
                form.get("node_usage_alert_gb") or 500),
        }
    except ValueError:
        return _settings_error(
            req, "Settings must be numbers." if lang == "en" else
            "تنظیمات باید عدد باشند.")
    bounds = {"session_days": (1, 3650),
              "lockout_max_failures": (1, 1000),
              "lockout_window_minutes": (1, 10080),
              "lockout_minutes": (1, 10080),
              "heartbeat_lost_minutes": (1, 10080),
              "node_usage_alert_gb": (1, 1000000)}
    for key, (low, high) in bounds.items():
        if not low <= values[key] <= high:
            return _settings_error(
                req, "%s must be between %d and %d." % (key, low, high)
                if lang == "en" else
                "مقدار %s باید بین %d تا %d باشد." % (key, low, high))
    if "reseller_domain" in form:
        raw_domain = (form.get("reseller_domain") or "").strip()
        domain = normalize_host_domain(raw_domain)
        if raw_domain and not domain:
            return _settings_error(
                req, "Reseller domain is not a valid hostname."
                if lang == "en" else
                "دامنه نماینده معتبر نیست.")
        if domain and (domain in admin_domains(app)
                       or domain == connect_domain(app)):
            return _settings_error(
                req, "Reseller domain must differ from the admin "
                "and connect domains." if lang == "en" else
                "دامنه نماینده باید با دامنه مدیر و اتصال نود "
                "متفاوت باشد.")
        if domain and conn.execute(
                "SELECT 1 FROM resellers WHERE sub_domain=?",
                (domain,)).fetchone():
            return _settings_error(
                req, "That domain is already a reseller "
                "subscription domain." if lang == "en" else
                "این دامنه قبلاً دامنه اشتراک یک نماینده است.")
        set_setting(conn, "reseller_domain", domain)
    for key, value in values.items():
        set_setting(conn, key, value)
    if "session_idle_minutes" in form:
        try:
            idle = int(form.get("session_idle_minutes") or 0)
        except ValueError:
            return _settings_error(
                req, "Idle timeout must be a number." if lang == "en"
                else "مهلت بی‌کاری باید عدد باشد.")
        if not 0 <= idle <= 10080:
            return _settings_error(
                req, "Idle timeout must be 0-10080 minutes."
                if lang == "en" else
                "مهلت بی‌کاری باید بین ۰ تا ۱۰۰۸۰ دقیقه باشد.")
        set_setting(conn, "session_idle_minutes", idle)
    conn.commit()
    req.lang = master_language
    req.set_cookie("wpd_lang", master_language,
                   max_age=DEFAULT_SESSION_DAYS * 86400)
    return redirect(req, "/admin/settings?tab=general&msg=settings_saved")


def handle_account_settings(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    username = (req.form.get("username") or "").strip()
    current = req.form.get("current_password", "")
    new_password = req.form.get("new_password", "")
    if not re.match(r"^[A-Za-z0-9_.\-]{2,64}$", username):
        return _settings_error(
            req, "Username must be 2-64 letters/digits/._-." if en else
            "نام کاربری باید ۲ تا ۶۴ نویسهٔ حرف/عدد/._- باشد.")
    if app.cfg.get("admin_username"):
        return _settings_error(
            req, "Username is fixed by RMD_ADMIN_USERNAME." if en
            else "نام کاربری با RMD_ADMIN_USERNAME ثابت شده است.", 403)
    changing_password = bool(new_password)
    if username.lower() != app.admin_username(conn).lower() \
            or changing_password:
        if not check_password(current, app.admin_password_hash(conn)):
            return _settings_error(
                req, "Current password is wrong." if en else
                "رمز فعلی اشتباه است.", 401)
    if changing_password:
        if app.cfg.get("admin_password_hash"):
            return _settings_error(
                req, "Password is fixed by RMD_ADMIN_PASSWORD_HASH."
                if en else
                "رمز با RMD_ADMIN_PASSWORD_HASH ثابت شده است.", 403)
        if len(new_password) < 10:
            return _settings_error(
                req, "Password must be at least 10 characters." if en
                else "رمز باید حداقل ۱۰ نویسه باشد.")
        if new_password != req.form.get("new_password2", ""):
            return _settings_error(
                req, "Passwords do not match." if en else
                "تکرار رمز یکسان نیست.")
        set_setting(conn, "admin_password_hash",
                    hash_password(new_password))
    set_setting(conn, "admin_username", username)
    if changing_password:
        current_token = req.cookies.get("wpd_session", "")
        conn.execute(
            "DELETE FROM sessions WHERE token_hash<>?",
            (hashlib.sha256(current_token.encode()).hexdigest(),))
    conn.commit()
    return redirect(req, "/admin/settings?tab=general&msg=account_saved")


def _totp_primary_guard(app, req, conn):
    identity = current_admin(app, req, conn)
    if identity is None or not identity.get("primary"):
        lang = getattr(req, "lang", "en")
        return _settings_error(
            req, "Only the primary admin manages two-factor login."
            if lang == "en" else
            "فقط مدیر اصلی ورود دومرحله‌ای را مدیریت می‌کند.", 403)
    return None


def handle_totp_setup(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    guard = _totp_primary_guard(app, req, conn)
    if guard is not None:
        return guard
    if totp_enabled(conn):
        return _settings_error(
            req, "Two-factor login is already on; disable it first."
            if en else
            "ورود دومرحله‌ای فعال است؛ اول غیرفعالش کنید.", 409)
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    try:
        set_setting(conn, "totp_pending_secret_enc",
                    encrypt_secret(app, secret))
    except Exception:
        conn.rollback()
        return _settings_error(
            req, "Secure secret storage is unavailable." if en else
            "ذخیرهٔ امن اسرار در دسترس نیست.", 503)
    conn.commit()
    uri = ("otpauth://totp/RMD%%20PANEL:%s?secret=%s&issuer="
           "RMD%%20PANEL" % (app.admin_username(conn), secret))
    body = (
        '<div class="card"><h1>%s</h1>'
        '<p>%s</p><div class="keybox">%s</div>'
        '<p class="mono">%s</p>'
        '<form method="post" action="/admin/settings/totp/enable">%s'
        '<label>%s</label>'
        '<input type="text" name="totp_code" dir="ltr" '
        'inputmode="numeric" required>'
        '<button class="btn" type="submit">%s</button></form></div>'
        % ("Two-factor login (TOTP)" if en else "ورود دومرحله‌ای (TOTP)",
           "Add this secret to your authenticator app, then enter a "
           "code to enable it. It is shown only here." if en else
           "این کلید را به اپ احراز هویت اضافه کنید و برای فعال‌سازی "
           "یک کد وارد کنید. فقط همین‌جا نمایش داده می‌شود.",
           esc(secret), esc(uri), csrf_field(req.csrf_token()),
           t(lang, "totp_code"),
           "Enable 2FA" if en else "فعال‌کردن 2FA"))
    return respond(req, 200, page(req, "2FA", body, authed=True,
                                  csrf=req.csrf_token()))


def handle_totp_enable(app, req, conn):
    lang = getattr(req, "lang", "en")
    guard = _totp_primary_guard(app, req, conn)
    if guard is not None:
        return guard
    secret = decrypt_secret(
        app, get_setting(conn, "totp_pending_secret_enc", "")) or ""
    counter = verify_totp(secret, req.form.get("totp_code", ""), app.now())
    if not secret or counter is None:
        return _settings_error(
            req, "Wrong two-factor code." if lang == "en" else
            "کد ورود دومرحله‌ای اشتباه است.", 401)
    set_setting(conn, "totp_secret_enc",
                get_setting(conn, "totp_pending_secret_enc", ""))
    set_setting(conn, "totp_pending_secret_enc", "")
    set_setting(conn, "totp_enabled", "1")
    set_setting(conn, "totp_last_counter", counter)
    conn.commit()
    return redirect(req, "/admin/settings?tab=general&msg=totp_enabled")


def handle_totp_disable(app, req, conn):
    lang = getattr(req, "lang", "en")
    guard = _totp_primary_guard(app, req, conn)
    if guard is not None:
        return guard
    if not check_password(req.form.get("current_password", ""),
                          app.admin_password_hash(conn)):
        return _settings_error(
            req, "Current password is wrong." if lang == "en" else
            "رمز فعلی اشتباه است.", 401)
    if totp_enabled(conn):
        secret = decrypt_secret(
            app, get_setting(conn, "totp_secret_enc", "")) or ""
        counter = verify_totp(secret, req.form.get("totp_code", ""),
                              app.now())
        last_used = get_setting(conn, "totp_last_counter", "")
        if counter is None or (last_used.isdigit()
                               and counter <= int(last_used)):
            return _settings_error(
                req, "Wrong two-factor code." if lang == "en" else
                "کد ورود دومرحله‌ای اشتباه است.", 401)
    set_setting(conn, "totp_enabled", "0")
    set_setting(conn, "totp_secret_enc", "")
    set_setting(conn, "totp_pending_secret_enc", "")
    set_setting(conn, "totp_last_counter", "")
    conn.commit()
    return redirect(req, "/admin/settings?tab=general&msg=totp_disabled")


def handle_revoke_sessions(app, req, conn):
    conn.execute("DELETE FROM sessions")
    conn.commit()
    req.set_cookie("wpd_session", "", max_age=0)
    return redirect(req, "/login?msg=sessions_revoked")


def handle_backup_settings(app, req, conn):
    lang = getattr(req, "lang", "en")
    form = req.form
    recipient = (form.get("backup_recipient_id") or "").strip()
    if recipient and not re.match(r"^-?\d{3,20}$", recipient):
        return _settings_error(
            req, "Recipient Telegram ID must be numeric."
            if lang == "en" else "آیدی تلگرام گیرنده باید عددی باشد.")
    schedule = (form.get("backup_schedule") or "manual").strip()
    if schedule not in ("manual", "daily", "weekly"):
        schedule = "manual"
    token = (form.get("backup_bot_token") or "").strip()
    if token and not re.match(r"^\d{5,}:[A-Za-z0-9_\-]{20,}$", token):
        return _settings_error(
            req, "The backup bot token format is not valid."
            if lang == "en" else "قالب توکن ربات بکاپ معتبر نیست.")
    set_setting(conn, "backup_enabled",
                "1" if form.get("backup_enabled") else "0")
    set_setting(conn, "backup_recipient_id", recipient)
    set_setting(conn, "backup_schedule", schedule)
    if form.get("backup_clear_token"):
        set_setting(conn, "backup_bot_token_enc", "")
    elif token:
        try:
            set_setting(conn, "backup_bot_token_enc",
                        encrypt_secret(app, token))
        except Exception:
            conn.rollback()
            return _settings_error(
                req, "Secure token storage is unavailable."
                if lang == "en" else
                "ذخیرهٔ امن توکن در دسترس نیست.", 503)
    conn.commit()
    return redirect(req, "/admin/settings?tab=backup&msg=settings_saved")


def handle_backup_send(app, req, conn):
    lang = getattr(req, "lang", "en")
    ok, error = send_backup_to_telegram(app, conn)
    conn.commit()
    if not ok:
        return _settings_error(
            req, ("Backup send failed: %s" % error) if lang == "en"
            else ("ارسال بکاپ انجام نشد: %s" % error), 502)
    return redirect(req, "/admin/settings?tab=backup&msg=backup_sent")


def handle_backup_verify(app, req, conn):
    lang = getattr(req, "lang", "fa")
    try:
        counts = verify_backup_restore(app, conn)
    except Exception as exc:
        set_setting(conn, "backup_last_status", "verify_failed")
        set_setting(conn, "backup_last_error", str(exc)[:300])
        conn.commit()
        return _settings_error(
            req, ("Backup restore verification failed: %s" % exc)
            if lang == "en" else
            ("تست بازیابی بکاپ انجام نشد: %s" % exc), 500)
    set_setting(conn, "backup_last_status", "verified")
    set_setting(conn, "backup_last_error", "")
    set_setting(conn, "backup_last_verified_at", app.now())
    conn.commit()
    return redirect(
        req, "/admin/settings?tab=backup&msg=backup_verified")


def handle_backup_download(app, req, conn):
    payload = json.dumps(build_central_backup(app, conn, include_secrets=True),
                         ensure_ascii=False, indent=2).encode("utf-8")
    encrypted = encrypt_backup(app, payload)
    filename = "rmd-panel-backup-%s.json.enc" % datetime.fromtimestamp(
        app.now(), TEHRAN).strftime("%Y%m%d-%H%M")
    return respond(
        req, 200, encrypted, "application/octet-stream",
        extra_headers=[("Content-Disposition",
                        'attachment; filename="%s"' % filename)])


def handle_reminders_process(app, req, conn):
    process_periodic(app, conn)
    conn.commit()
    return redirect(req, "/admin/dashboard?msg=reminders_processed")


def csv_safe(value):
    """Neutralise spreadsheet formula injection in exported cells."""
    if isinstance(value, str):
        stripped = value.lstrip(" \t\r\n\x0b\x0c")
        if stripped[:1] in ("=", "+", "-", "@", "|", "%"):
            return "'" + value
    return value


def handle_export(app, req, conn, kind, fmt):
    if kind not in ("sales_orders", "backup"):
        return respond(req, 404, page(req, "پیدا نشد", alert_html(
            "err", "صفحه پیدا نشد."), authed=True,
            csrf=req.csrf_token()))
    if kind == "backup":
        if fmt != "json":
            return respond(req, 404, page(
                req, "Export", alert_html("err", "Not found."),
                authed=True, csrf=req.csrf_token()))
        body = json.dumps(build_central_backup(app, conn),
                          ensure_ascii=False, indent=2).encode("utf-8")
        return respond(
            req, 200, body, "application/json; charset=utf-8",
            extra_headers=[("Content-Disposition",
                            'attachment; filename="central-backup.json"')])
    try:
        rows = _export_rows(app, conn, kind)
    except ValueError:
        return respond(req, 404, page(
            req, "Export", alert_html("err", "Not found."),
            authed=True, csrf=req.csrf_token()))
    if fmt == "json":
        body = json.dumps(rows, ensure_ascii=False,
                          indent=2).encode("utf-8")
        return respond(
            req, 200, body, "application/json; charset=utf-8",
            extra_headers=[("Content-Disposition",
                            'attachment; filename="%s.json"' % kind)])
    output = io.StringIO()
    fields = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    writer = csv.DictWriter(output, fieldnames=fields or ["empty"])
    writer.writeheader()
    for row in rows:
        writer.writerow({
            key: csv_safe(json.dumps(value, ensure_ascii=False)
                          if isinstance(value, (list, dict)) else value)
            for key, value in row.items()})
    return respond(
        req, 200, output.getvalue().encode("utf-8"),
        "text/csv; charset=utf-8",
        extra_headers=[("Content-Disposition",
                        'attachment; filename="%s.csv"' % kind)])


def handle_dashboard(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    now = app.now()
    csrf = req.csrf_token()
    gateways = conn.execute("SELECT * FROM gateways").fetchall()
    gateways_online = sum(1 for gw in gateways if gw["enabled"]
                          and gw["last_heartbeat_at"]
                          and now - int(gw["last_heartbeat_at"])
                          <= NODE_ONLINE_WINDOW_SECONDS)
    gateways_pending = sum(1 for gw in gateways
                           if gw["approval_status"] == "pending_approval")
    nodes_total = conn.execute("SELECT COUNT(*) AS c FROM nodes").fetchone()["c"]
    users = conn.execute("SELECT * FROM node_users ORDER BY created_at DESC").fetchall()
    users_active = sum(1 for u in users if user_status_key(u, now) == "active")
    users_expiring = sum(1 for u in users if u["expires_at"] and now < u["expires_at"] <= now + 30*86400 and user_status_key(u, now) == "active")
    resellers = conn.execute("SELECT * FROM resellers ORDER BY created_at DESC").fetchall()
    resellers_active = sum(1 for r in resellers if reseller_active(r, now))
    sales_pending = conn.execute("SELECT COUNT(*) AS c FROM sales_orders WHERE status='pending'").fetchone()["c"]
    sales_approved = conn.execute("SELECT COUNT(*) AS c FROM sales_orders WHERE status='approved'").fetchone()["c"]
    revenue = conn.execute("SELECT COALESCE(SUM(price),0) AS s FROM sales_orders WHERE status='approved'").fetchone()["s"]
    revenue_today = conn.execute(
        "SELECT COALESCE(SUM(price),0) AS s FROM sales_orders "
        "WHERE status='approved' AND created_at>=?",
        (now - 86400,)).fetchone()["s"]
    revenue_dns = conn.execute(
        "SELECT COALESCE(SUM(price),0) AS s FROM sales_orders "
        "WHERE status='approved' AND kind='dns'").fetchone()["s"]
    revenue_panel = conn.execute(
        "SELECT COALESCE(SUM(price),0) AS s FROM sales_orders "
        "WHERE status='approved' AND kind='reseller'"
    ).fetchone()["s"]
    revenue_month = conn.execute(
        "SELECT COALESCE(SUM(price),0) AS s FROM sales_orders "
        "WHERE status='approved' AND created_at>=?",
        (now - 30 * 86400,)).fetchone()["s"]
    top_reseller = conn.execute(
        "SELECT owner, COALESCE(SUM(price),0) AS s FROM sales_orders "
        "WHERE status='approved' GROUP BY owner ORDER BY s DESC LIMIT 1"
    ).fetchone()
    top_node = conn.execute(
        "SELECT name, COALESCE(usage_bytes,0) AS u FROM gateways "
        "ORDER BY u DESC LIMIT 1").fetchone()
    expiring_7 = sum(
        1 for u in users if u["expires_at"]
        and now < u["expires_at"] <= now + 7 * 86400
        and user_status_key(u, now) == "active")
    recent_users = users[:8]
    recent_orders = conn.execute("SELECT * FROM sales_orders ORDER BY created_at DESC LIMIT 8").fetchall()
    bot = load_bot_settings(app, conn)
    backup = load_backup_settings(app, conn)
    def stat_cards(items):
        return '<div class="stats">%s</div>' % "".join(
            '<div class="stat"><div class="label">%s</div><div class="value">%s</div></div>' % (esc(a), esc(b)) for a,b in items)
    warnings = ""
    if gateways_pending:
        warnings += alert_html("warn", ("%d gateway(s) await approval." % gateways_pending) if en else ("%d سرور نود در انتظار تأیید است." % gateways_pending))
    if sales_pending:
        warnings += alert_html("warn", ("%d sales order(s) await approval." % sales_pending) if en else ("%d سفارش فروش در انتظار تأیید است." % sales_pending))
    user_rows = "".join(
        '<tr><td data-label="%s"><a href="/admin/users?q=%s">%s</a><span class="sub">%s</span></td><td data-label="%s">%s</td><td data-label="%s">%s</td><td data-label="%s">%s</td></tr>' % (
            "User" if en else "کاربر", esc(u["username"]), esc(u["username"]), esc(u["customer"] or "—"),
            t(lang,"plan"), esc(plan_label(u["plan"],lang)), t(lang,"status"), esc({"active":"فعال","disabled":"غیرفعال","expired":"منقضی"}.get(user_status_key(u,now),user_status_key(u,now)) if not en else user_status_key(u,now).title()),
            t(lang,"expires"), esc(fmt_ts(u["expires_at"])) if u["expires_at"] else "—") for u in recent_users)
    order_rows = "".join(
        '<tr><td data-label="%s">%s</td><td data-label="%s">%s</td><td data-label="%s">%s</td><td data-label="%s">%s</td></tr>' % (
            "Order" if en else "سفارش", esc(o["offer_title"] or o["kind"]),
            "Buyer" if en else "خریدار", esc("@" + o["telegram_username"] if o["telegram_username"] else o["telegram_user_id"]),
            t(lang,"status"), esc(order_status_label(o["status"],lang)),
            "Price" if en else "قیمت", esc(format(o["price"],","))) for o in recent_orders)
    bot_connected = bot.get("webhook_status") == "connected"
    bot_label = ("Connected" if en else "متصل") if bot_connected else ("Off" if en else "خاموش") if not bot["enabled"] else ("Needs attention" if en else "نیازمند بررسی")
    msg = req.query.get("msg","")
    try:
        upd = panel_update_status(app, conn)
    except Exception:
        conn.rollback()
        upd = {"available": False, "version": PANEL_VERSION}
    update_banner = ""
    if upd.get("available"):
        update_banner = (
            '<div class="card"><b>⬆ آپدیت تازه پنل مستر: '
            'نسخه %s</b> <span class="muted">(فعلی %s)</span>'
            '<a class="btn" style="margin-inline-start:10px" '
            'href="/admin/update">آپدیت</a></div>'
            % (esc(upd.get("version") or ""),
               esc(PANEL_VERSION)))
    body = ((alert_html("ok", msg_text(req,msg)) if msg in MSG_FA else "") + warnings + update_banner
        + '<div class="page-head"><h1>%s</h1><a class="btn" href="/admin/nodes">+ %s</a></div>' % (t(lang,"dashboard"), t(lang,"nodes"))
        + stat_cards([("Gateways online" if en else "سرور نود آنلاین", "%d/%d" % (gateways_online,len(gateways))),
                      ("Active users" if en else "کاربر فعال", users_active),
                      ("Pending sales" if en else "فروش در انتظار", sales_pending),
                      ("Revenue (Toman)" if en else "درآمد (تومان)", format(int(revenue or 0),","))])
        + '<details class="advanced"><summary>%s</summary>%s</details>' % (
            "More stats" if en else "آمار بیشتر",
            stat_cards([("Logical nodes" if en else "نود", nodes_total),
                      ("Resellers" if en else "نماینده‌ها", "%d/%d" % (resellers_active,len(resellers))),
                      ("Expiring users" if en else "کاربر نزدیک انقضا", users_expiring),
                      ("Approved sales" if en else "فروش تأییدشده", sales_approved),
                      ("Subscription revenue" if en else "درآمد اشتراک", format(int(revenue_dns or 0),",")),
                      ("Panel revenue" if en else "درآمد پنل", format(int(revenue_panel or 0),",")),
                      ("Revenue today" if en else "درآمد امروز", format(int(revenue_today or 0),",")),
                      ("Revenue 30 days" if en else "درآمد ۳۰ روز", format(int(revenue_month or 0),",")),
                      ("Expiring in 7 days" if en else "انقضا تا ۷ روز", expiring_7),
                      ("Top node usage" if en else "پرمصرف‌ترین نود",
                       "%s · %s" % (top_node["name"], human_bytes(top_node["u"]))
                       if top_node else "—"),
                      ("Top seller" if en else "پرفروش‌ترین فروشنده",
                       "%s · %s" % (top_reseller["owner"],
                                     format(int(top_reseller["s"] or 0), ","))
                       if top_reseller else "—"),
                      ("Total usage" if en else "مصرف کل",
                       human_bytes(sum(int(gw["usage_bytes"] or 0)
                                       for gw in gateways))),
                      ("Offline nodes" if en else "نود آفلاین",
                       sum(1 for gw in gateways if gw["enabled"]
                           and gw["last_heartbeat_at"]
                           and now - int(gw["last_heartbeat_at"])
                           > NODE_ONLINE_WINDOW_SECONDS)),
                      ("Backup status" if en else "وضعیت بکاپ",
                       backup["last_status"] or "—")]))
        + '<div class="card"><div class="bot-strip"><span class="status-dot %s"></span><div><b>%s</b><div class="muted small">%s · <span class="mono">%s</span></div></div><a style="margin-inline-start:auto" href="/admin/sales">%s</a></div></div>' % (
            "ok" if bot_connected else "err" if bot["enabled"] else "", "Sales bot" if en else "ربات فروش", bot_label,
            esc("@" + bot["username"] if bot.get("username") else "—"), t(lang,"sales"))
        + '<div class="card"><div class="page-head"><h2>%s</h2><a href="/admin/users">%s</a></div><div class="table-wrap"><table class="responsive"><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div>%s</div>' % (
            "Recent users" if en else "کاربران اخیر", "View all" if en else "مشاهده همه", "User" if en else "کاربر", t(lang,"plan"), t(lang,"status"), t(lang,"expires"), user_rows,
            "" if recent_users else '<div class="empty">%s</div>' % ("No users yet." if en else "هنوز کاربری نیست."))
        + '<div class="card"><div class="page-head"><h2>%s</h2><a href="/admin/sales">%s</a></div><div class="table-wrap"><table class="responsive"><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div>%s</div>' % (
            "Recent sales orders" if en else "سفارش‌های فروش اخیر", "View all" if en else "مشاهده همه", "Order" if en else "سفارش", "Buyer" if en else "خریدار", t(lang,"status"), "Price" if en else "قیمت", order_rows,
            "" if recent_orders else '<div class="empty">%s</div>' % ("No sales orders yet." if en else "هنوز سفارش فروشی نیست."))
)
    return respond(req,200,page(req,t(lang,"dashboard"),body,authed=True,csrf=csrf))

def api_error(req, status, code, lic=None, app=None, extra=None):
    message_fa, message_en = API_ERRORS.get(
        code, ("خطای نامشخص.", "Unknown error."))
    obj = {
        "status": code,
        "code": code,
        "error": message_fa,
        "error_fa": message_fa,
        "error_en": message_en,
        "message_fa": message_fa,
        "message_en": message_en,
        "heartbeat_interval_seconds": HEARTBEAT_INTERVAL_SECONDS,
    }
    if app is not None:
        obj["server_time"] = app.now()
    if extra:
        obj.update(extra)
    return json_respond(req, status, obj)








def validate_reported_binding(req, app, fields):
    if fields["domain"] and not valid_domain(fields["domain"]):
        return api_error(req, 400, "invalid_domain", app=app)
    if fields["server_ip"] and not valid_ip(fields["server_ip"]):
        return api_error(req, 400, "invalid_ip", app=app)
    return None
















# --------------------------------------------------------------------------
# Node mode: shared gateways + logical nodes (tenants)
#
# A physical gateway joins outbound-only (one-time join code -> Bearer
# credential, hashes only in the DB) and polls heartbeat; management
# needs no inbound port on the gateway. Several logical nodes share
# one gateway/IP; each carries tenant id, plan, SNI domains and the
# registered user IPs used for routing. End-user service ports are the
# standard DNS 53 / HTTPS-SNI 443 / HTTP 80.
# --------------------------------------------------------------------------

def node_secret_hash(value):
    return hashlib.sha256((value or "").strip().encode("utf-8")).hexdigest()


def new_gateway_join_code():
    return "rmd_join_" + secrets.token_urlsafe(24)


def new_gateway_credential():
    return "rmd_node_" + secrets.token_urlsafe(32)


def get_gateway(conn, gateway_id):
    return conn.execute("SELECT * FROM gateways WHERE id=?",
                        (gateway_id,)).fetchone()


SECONDARY_DNS = "1.1.1.1"


def gateway_dns_pair(gateway):
    """(primary, secondary) DNS shown to a user, everywhere.

    Primary is the gateway domain when set, else its server IP,
    else the last IP the node reported; secondary is always
    1.1.1.1. The rich subscription page, the delivery card, theme
    values and bot delivery all use this one helper so the pair
    can never drift between surfaces.
    """
    if gateway is not None:
        for key in ("domain", "server_ip", "last_reported_ip"):
            try:
                value = gateway[key]
            except (KeyError, IndexError, TypeError):
                # Dict without the key, or a Row from a query
                # that did not select the column.
                continue
            # Strip each candidate on its own: a whitespace-only
            # domain must not shadow a real server IP.
            primary = str(value or "").strip()
            if primary:
                return primary, SECONDARY_DNS
    return "", SECONDARY_DNS


def get_logical_node(conn, node_id):
    return conn.execute("SELECT * FROM nodes WHERE id=?",
                        (node_id,)).fetchone()


def gateway_online(gateway, now):
    return bool(gateway["last_heartbeat_at"]) and \
        now - int(gateway["last_heartbeat_at"]) <= \
        NODE_ONLINE_WINDOW_SECONDS


def gateway_status_key(gateway, now):
    """disabled > online > offline (seen before) > pending_join."""
    if not gateway["enabled"]:
        return "disabled"
    if gateway_online(gateway, now):
        return "online"
    if gateway["last_heartbeat_at"]:
        return "offline"
    return "pending_join"


def logical_nodes_of(conn, gateway_id):
    return conn.execute(
        "SELECT * FROM nodes WHERE gateway_id=? ORDER BY rowid",
        (gateway_id,)).fetchall()


def ensure_gateway_logical_node(conn, gateway, now):
    """Every gateway gets one default logical node automatically."""
    existing = logical_nodes_of(conn, gateway["id"])
    if existing:
        conn.execute(
            "UPDATE gateways SET default_node_done=1 WHERE id=?",
            (gateway["id"],))
        return existing[0]
    if gateway["default_node_done"]:
        return None
    slug = re.sub(r"[^a-z0-9]+", "-", gateway["name"].lower()).strip("-")
    tenant = "%s-%s" % (slug[:40] or "node", secrets.token_hex(3))
    node_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        (node_id, gateway["id"], tenant, gateway["name"], "gaming",
         now, now))
    conn.execute(
        "UPDATE gateways SET default_node_done=1 WHERE id=?",
        (gateway["id"],))
    return get_logical_node(conn, node_id)


def _json_list(raw):
    try:
        value = json.loads(raw or "[]")
    except Exception:
        return []
    return value if isinstance(value, list) else []


def parse_registered_ips(raw):
    """Registered IPs of a node user as a list.

    Stored comma-separated in node_users.registered_ip (a single IP
    is the legacy shape). Only host addresses are returned: a wider
    CIDR cannot be represented in the core's allowed_ips and is
    dropped rather than silently widening access.
    """
    out = []
    for part in re.split(r"[,;\s]+", str(raw or "").strip()):
        if not part:
            continue
        try:
            if "/" in part:
                network = ipaddress.ip_network(part, strict=False)
                if network.num_addresses != 1:
                    continue
                value = network.network_address.compressed
            else:
                value = ipaddress.ip_address(part).compressed
        except Exception:
            continue
        if value not in out:
            out.append(value)
        if len(out) >= 16:
            break
    return out


def assigned_users_of(conn, node_id):
    return conn.execute(
        "SELECT * FROM node_users WHERE node_id=? ORDER BY rowid",
        (node_id,)).fetchall()


def get_node_user(conn, user_id):
    return conn.execute("SELECT * FROM node_users WHERE id=?",
                        (user_id,)).fetchone()


def user_status_key(user, now):
    if not user["enabled"]:
        return "disabled"
    if user["expires_at"] and int(user["expires_at"]) <= now:
        return "expired"
    return "active"


def _assigned_user_config(user, node, gateway_enabled, now,
                          reseller=None, wallet_active=True,
                          expiry_applies=True):
    status = user_status_key(user, now)
    reseller_ok = True
    if user["reseller_id"]:
        reseller_ok = bool(reseller) and bool(reseller["enabled"]) \
            and wallet_active \
            and not (expiry_applies and reseller["expires_at"]
                     and int(reseller["expires_at"]) <= now)
        if not reseller_ok and status == "active":
            status = "disabled"
    return {
        "user_id": user["id"],
        "node_id": node["id"],
        "tenant_id": node["tenant_id"],
        "customer": user["customer"],
        "username": user["username"],
        "plan": normalize_plan(user["plan"]) or "gaming",
        "registered_ip": user["registered_ip"],
        "traffic_cap_bytes": int(user["traffic_cap_bytes"] or 0),
        "max_clients": int(user["max_clients"] or 0),
        "expires_at": int(user["expires_at"])
        if user["expires_at"] else None,
        "enabled": bool(user["enabled"]),
        "download_enabled": user_download_enabled(user),
        "custom_policies": user_custom_policies(user),
        "status": status,
        "reseller_id": user["reseller_id"] or None,
        "effective_enabled": bool(
            gateway_enabled and node["enabled"] and reseller_ok
            and status == "active"),
        "usage_bytes": user["usage_bytes"],
        "client_count": user["last_client_count"],
        "note": user["note"] if "note" in user.keys() else "",
        "traffic_reset_cycle": (
            user["traffic_reset_cycle"]
            if "traffic_reset_cycle" in user.keys() else ""),
        "usage_reset_at": (
            int(user["usage_reset_at"] or 0)
            if "usage_reset_at" in user.keys() else 0),
    }


def gateway_config(conn, gateway, now=None):
    """The gateway's assigned, versioned config (heartbeat answer).

    Routing data (tenant, plan, SNI domains, registered user IPs and
    assigned users with caps/expiry/usage/status) is real,
    master-managed data. Plan rule definitions are synced from the
    panel settings (plan_definitions per tenant + plans[].policies);
    the node matcher applies them instead of its built-in defaults.
    Before approval
    (pending/rejected/awaiting) no routing/user/plan config is
    delivered at all and the end-user service stays inactive.
    """
    if now is None:
        now = int(time.time())
    approval = gateway["approval_status"] or "awaiting_join"
    approved = approval == "approved"
    enabled = bool(gateway["enabled"]) and approved
    nodes = []
    tenants = []
    all_users = []
    plan_definitions = get_plan_definitions(conn) if approved else {}
    policy = access_policy(conn) if approved else {
        "custom_blocked": [], "custom_direct": [],
        "allow_all": False, "rate_limit_qps": 0, "upstreams": []}
    if approved:
        # Settle PAYG wallets so an exhausted panel drops out of
        # this very config instead of the next periodic run.
        bill_all_reseller_wallets(conn, now)
        resellers = {r["id"]: r for r in conn.execute(
            "SELECT * FROM resellers").fetchall()}
        wallet_active = {}
        for rid, rrow in resellers.items():
            _w, wallet_active[rid] = reseller_wallet_state(
                conn, rrow, now, bill=False)
            wallet_active[rid] = (
                wallet_active[rid],
                _w is None or _w["billing_mode"] == "legacy")
        owner_id = gateway["owner_reseller_id"] or ""
        for node in logical_nodes_of(conn, gateway["id"]):
            node_enabled = bool(node["enabled"])
            raw_users = assigned_users_of(conn, node["id"])
            if owner_id:
                # A reseller gateway only ever receives that
                # reseller's own users, even if legacy/admin data
                # points another account at one of its nodes.
                raw_users = [u for u in raw_users
                             if u["reseller_id"] == owner_id]
            users = [_assigned_user_config(
                user, node, enabled, now,
                resellers.get(user["reseller_id"]),
                *wallet_active.get(user["reseller_id"],
                                   (True, True)))
                for user in raw_users]
            all_users.extend(users)
            sni_domains = _json_list(node["sni_domains"])
            nodes.append({
                "node_id": node["id"],
                "tenant_id": node["tenant_id"],
                "name": node["name"],
                "enabled": node_enabled,
                "effective_enabled": bool(enabled and node_enabled),
                "plan": normalize_plan(node["plan"]) or "gaming",
                "sni_domains": sni_domains,
                "registered_user_ips": _json_list(
                    node["registered_user_ips"]),
                "users": users,
            })
            # Canonical agent shape (internal/nodeagent.RemoteConfig):
            # tenants[]/clients[]. The nodes[]/users[] view above is
            # kept for the panel's own contract; both describe the
            # same snapshot. A client whose registered IP is a wider
            # CIDR than a host route cannot be represented in the
            # core's allowed_ips, so it is sent without an IP (never
            # matches) instead of silently widening access.
            allowed_plans = ["gaming"]
            clients = []
            for user in users:
                allowed_ips = parse_registered_ips(
                    user["registered_ip"])
                cap = int(user["max_clients"] or 0)
                if user.get("reseller_id"):
                    cap = max(1, min(5, cap or 1))
                # Every registered IP syncs (multi-IP accounts);
                # max_clients caps the count, 0 means uncapped up
                # to the node's 16-IP ceiling.
                allowed_ips = allowed_ips[:cap if cap > 0 else 16]
                # Per-user download routing: open adds the
                # enable_downloads client policy (the node lifts
                # its download veto for this client only, so game
                # download/update domains are proxied under their
                # game category); closed omits it and those domains
                # go direct. download_enabled is the explicit
                # authoritative flag for newer nodes. It is never
                # part of plan_definitions, so it cannot leak to
                # other users through the plan rules.
                download_enabled = bool(user["download_enabled"])
                custom_policies = effective_custom_policies(
                    user, plan_definitions.get("gaming", []))
                if download_enabled:
                    custom_policies.append("enable_downloads")
                clients.append({
                    "id": user["user_id"],
                    "name": user["username"],
                    "allowed_ips": allowed_ips,
                    "profile_plan": normalize_plan(user["plan"])
                    or "gaming",
                    "custom_policies": custom_policies,
                    "download_enabled": download_enabled,
                    "max_clients": cap,
                    "traffic_limit_gb": (
                        user["traffic_cap_bytes"] / float(1024 ** 3)
                        if user["traffic_cap_bytes"] else 0),
                    "expires_at": user["expires_at"] or 0,
                    "enabled": user["effective_enabled"],
                    "note": user.get("note", ""),
                    "traffic_reset_cycle":
                        user.get("traffic_reset_cycle", ""),
                    "traffic_reset_at":
                        int(user.get("usage_reset_at") or 0),
                })
            tenant = {
                "tenant_id": node["tenant_id"],
                "node_id": node["id"],
                "name": node["name"],
                "enabled": node_enabled,
                "domain": sni_domains[0] if sni_domains else "",
                "sni_domains": sni_domains,
                "allowed_plans": allowed_plans,
                "plan_definitions": plan_definitions,
                # Advanced access policy: the Go node applies these
                # per tenant (custom lists, allow_all, rate limit,
                # per-tenant upstream pool).
                "allow_all": policy["allow_all"],
                "custom_blocked": policy["custom_blocked"],
                "custom_direct": policy["custom_direct"],
                "clients": clients,
            }
            if policy["rate_limit_qps"] > 0:
                tenant["rate_limit_qps"] = policy["rate_limit_qps"]
            if policy["upstreams"]:
                tenant["upstreams"] = policy["upstreams"]
            tenants.append(tenant)
    return {
        "config_version": int(gateway["config_version"]),
        "cache_flush_seq": int(
            gateway["cache_flush_seq"] or 0)
        if "cache_flush_seq" in gateway.keys() else 0,
        "enabled": enabled,
        "service_active": enabled,
        "approval_status": approval,
        "gateway_id": gateway["id"],
        "name": gateway["name"],
        "heartbeat_interval_seconds": NODE_HEARTBEAT_INTERVAL_SECONDS,
        "management": {
            "mode": "outbound_heartbeat_pull",
            "inbound_port_required": False,
        },
        "service_ports": dict(NODE_SERVICE_PORTS),
        "sync": {
            "mode": "heartbeat_pull",
            "routing_config_included": approved,
            "assigned_users_included": approved,
            # Plan catalog + editable rule definitions are synced
            # from panel settings; the node applies them in its
            # matcher (always-locked categories stay locked).
            "plan_catalog_included": approved,
            "plan_definitions_synced": approved,
        },
        "nodes": nodes,
        "tenants": tenants,
        "plans": ([{
            "id": plan,
            "label_en": PLAN_EN[plan],
            "label_fa": PLAN_FA[plan],
            "policies": list(plan_definitions.get(plan, [])),
        } for plan in PLANS] if approved else []),
        "plan_definitions": plan_definitions,
        "users": all_users,
    }


def log_node_event(conn, gateway_id, event, detail="", ip="", now=None,
                   node_id=""):
    """Audit log for node mode; detail must never carry a secret."""
    conn.execute(
        "INSERT INTO node_events(gateway_id,node_id,event,detail,ip,ts) "
        "VALUES(?,?,?,?,?,?)",
        (gateway_id or "", node_id or "", event,
         (detail or "")[:500], ip or "",
         int(now if now is not None else time.time())))

def issue_gateway_join_code(app, conn, gateway_id):
    """Revoke any pending code and issue a fresh one; returns the raw
    code (shown to the master once, only its hash is stored)."""
    now = app.now()
    conn.execute(
        "UPDATE gateway_join_codes SET revoked_at=? WHERE gateway_id=? "
        "AND used_at IS NULL AND revoked_at IS NULL", (now, gateway_id))
    raw = new_gateway_join_code()
    conn.execute(
        "INSERT INTO gateway_join_codes(id,gateway_id,code_hash,"
        "expires_at,created_at) VALUES(?,?,?,?,?)",
        (str(uuid.uuid4()), gateway_id, node_secret_hash(raw),
         now + NODE_JOIN_CODE_TTL_SECONDS, now))
    return raw


def pending_join_code(conn, gateway_id):
    """Latest unused/unrevoked join-code row (may already be expired)."""
    return conn.execute(
        "SELECT * FROM gateway_join_codes WHERE gateway_id=? "
        "AND used_at IS NULL AND revoked_at IS NULL "
        "ORDER BY rowid DESC LIMIT 1",
        (gateway_id,)).fetchone()


def bump_gateway_config(conn, gateway_id, now):
    conn.execute(
        "UPDATE gateways SET config_version=config_version+1,"
        "updated_at=? WHERE id=?", (now, gateway_id))


def human_bytes(value):
    if value is None:
        return "—"
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return ("%d %s" % (size, unit)) if unit == "B" else \
                ("%.1f %s" % (size, unit))
        size /= 1024.0
    return "—"


def ago_text(ts, now, lang):
    if not ts:
        return "never" if lang == "en" else "هرگز"
    seconds = max(0, now - int(ts))
    if seconds < 60:
        return "just now" if lang == "en" else "همین حالا"
    minutes = seconds // 60
    if minutes < 60:
        return ("%d min ago" % minutes) if lang == "en" else \
            ("%d دقیقه پیش" % minutes)
    hours = minutes // 60
    if hours < 24:
        return ("%d h ago" % hours) if lang == "en" else \
            ("%d ساعت پیش" % hours)
    days = hours // 24
    return ("%d d ago" % days) if lang == "en" else ("%d روز پیش" % days)


# --- master UI: gateways with their logical nodes -------------------------

def _gateway_badge(gateway, now, lang):
    en = lang == "en"
    key = gateway_status_key(gateway, now)
    labels = {
        "online": ("Online" if en else "آنلاین", "b-active"),
        "offline": ("Offline" if en else "آفلاین", "b-expired"),
        "disabled": ("Disabled" if en else "غیرفعال", "b-disabled"),
        "pending_join": ("Pending join" if en else "در انتظار اتصال",
                         "b-pending_activation"),
    }
    label, css = labels[key]
    return '<span class="badge %s">%s</span>' % (css, label)


def _approval_badge(gateway, lang):
    en = lang == "en"
    labels = {
        "awaiting_join": ("Awaiting join" if en else "در انتظار اتصال",
                          "b-pending_activation"),
        "pending_approval": ("Pending approval" if en else
                             "در انتظار تأیید", "b-pending_activation"),
        "approved": ("Approved" if en else "تأییدشده", "b-active"),
        "rejected": ("Rejected" if en else "ردشده", "b-revoked"),
    }
    label, css = labels.get(gateway["approval_status"],
                            labels["awaiting_join"])
    return '<span class="badge %s">%s</span>' % (css, label)


def _node_form_fields(lang, values=None):
    """Logical-node form fields (add + edit modals share this)."""
    en = lang == "en"
    v = values or {}

    def val(name):
        return esc(v.get(name, ""))

    plan_options_html = "".join(
        '<option value="%s"%s>%s (%s)</option>'
        % (plan, " selected" if normalize_plan(
            v.get("plan", "gaming")) == plan else "",
           plan_label(plan, lang), plan)
        for plan in PLANS)
    return (
        '<label>%s *</label>'
        '<input type="text" name="name" required maxlength="80" value="%s">'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="text" name="tenant_id" dir="ltr" maxlength="64" '
        'placeholder="tenant-1" value="%s">'
        '<p class="muted small">%s</p></div>'
        '<div><label>%s</label><select name="plan">%s</select></div>'
        '</div>'
        '<label>%s</label>'
        '<textarea name="sni_domains" dir="ltr" rows="3" '
        'placeholder="example.com&#10;cdn.example.com">%s</textarea>'
        '<p class="muted small">%s</p>'
        '<label>%s</label>'
        '<textarea name="registered_user_ips" dir="ltr" rows="3" '
        'placeholder="203.0.113.10&#10;198.51.100.0/24">%s</textarea>'
        '<p class="muted small">%s</p>'
        % ("Logical node name" if en else "نام نود", val("name"),
           "Tenant ID" if en else "شناسهٔ بخش", val("tenant_id"),
           ("Unique routing identity; empty = generated."
            if en else "هویت یکتای مسیریابی؛ خالی = خودکار ساخته می‌شود."),
           "Plan" if en else "پلن", plan_options_html,
           "SNI domains (one per line)" if en else
           "دامنه‌های سرویس (هر خط یکی)", val("sni_domains"),
           ("Domains whose SNI routes to this logical node."
            if en else "دامنه‌های بازی/سرویسی که از این نود رد می‌شوند."),
           "Registered user IPs (one per line, IP or CIDR)" if en else
           "IPهای ثبت‌شدهٔ کاربران (هر خط یکی، IP یا CIDR)",
           val("registered_user_ips"),
           ("Source IPs registered for this tenant's users."
            if en else "IPهای مبدأ ثبت‌شده برای کاربران این بخش.")))


def handle_nodes(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    now = app.now()
    csrf = req.csrf_token()
    gateways = conn.execute(
        "SELECT * FROM gateways ORDER BY "
        "(approval_status='pending_approval') DESC, rowid").fetchall()
    nodes_by_gateway = {}
    for node in conn.execute(
            "SELECT * FROM nodes ORDER BY rowid").fetchall():
        nodes_by_gateway.setdefault(node["gateway_id"], []).append(node)
    users_by_node = {}
    for user in conn.execute(
            "SELECT * FROM node_users ORDER BY rowid").fetchall():
        users_by_node.setdefault(user["node_id"], []).append(user)
    events_by_gateway = {}
    for event in conn.execute(
            "SELECT * FROM node_events ORDER BY id DESC LIMIT 200"
    ).fetchall():
        bucket = events_by_gateway.setdefault(event["gateway_id"], [])
        if len(bucket) < 8:
            bucket.append(event)
    online = sum(1 for gw in gateways
                 if gateway_status_key(gw, now) == "online")
    pending = sum(1 for gw in gateways
                  if gw["approval_status"] == "pending_approval")
    logical_total = sum(len(v) for v in nodes_by_gateway.values())

    def stat(label, value):
        return ('<div class="stat"><div class="label">%s</div>'
                '<div class="value">%s</div></div>' % (esc(label), value))

    cards = []
    modals = []
    for gw in gateways:
        gid = esc(gw["id"])
        nodes = nodes_by_gateway.get(gw["id"], [])
        code_row = pending_join_code(conn, gw["id"])
        if code_row is None:
            code_text = "—"
        elif int(code_row["expires_at"]) > now:
            code_text = ("pending, expires %s"
                         % fmt_ts(code_row["expires_at"])) if en else \
                ("در انتظار استفاده، انقضا %s"
                 % fmt_ts(code_row["expires_at"]))
        else:
            code_text = "expired" if en else "منقضی شده"
        if gw["approval_status"] == "approved" and gw["credential_hash"]:
            cred_text = "final" if en else "نهایی ثبت شده"
            if gw["provisional_credential_hash"]:
                cred_text += (" (delivery pending)" if en else
                              " (تحویل در انتظار تأیید نود)")
        elif gw["provisional_credential_hash"]:
            cred_text = "provisional (pre-approval)" if en else \
                "موقت (پیش از تأیید)"
        else:
            cred_text = "not issued / revoked" if en else \
                "صادر نشده / باطل شده"
        menu_items = [
            menu_action(
                csrf, "/admin/nodes/gateways/%s/join-code" % gid,
                "New join code (rotate credential)" if en else
                "کد اتصال جدید (تعویض کلید اتصال)",
                confirm=(
                    "Issue a new one-time join code? The current "
                    "credential keeps working until the gateway joins "
                    "with the new code; then the old one dies."
                    if en else
                    "کد اتصال یک‌بارمصرف جدید ساخته شود؟ کلید اتصالٔ فعلی "
                    "تا وقتی سرور نود با کد جدید وصل شود کار می‌کند و "
                    "بعد از آن باطل می‌شود."),
                confirm_ok="Issue code" if en else "ساخت کد"),
        ]
        if code_row is not None and int(code_row["expires_at"]) > now:
            menu_items.append(menu_action(
                csrf, "/admin/nodes/gateways/%s/revoke-join-code" % gid,
                "Revoke pending join code" if en else
                "ابطال کد اتصال در انتظار",
                confirm=("Revoke the pending join code?" if en else
                         "کد اتصال در انتظار باطل شود؟"),
                confirm_ok="Revoke" if en else "ابطال"))
        if gw["enabled"]:
            menu_items.append(menu_action(
                csrf, "/admin/nodes/gateways/%s/disable" % gid,
                "Disable gateway" if en else "غیرفعال‌کردن سرور نود",
                confirm=(
                    "Disable this gateway? All its logical nodes stop "
                    "on its next heartbeat (at most about 30 seconds "
                    "while online)." if en else
                    "این سرور نود غیرفعال شود؟ همهٔ نودها زیر آن "
                    "در اتصال خودکار بعدی (حداکثر حدود ۳۰ ثانیه، وقتی "
                    "آنلاین است) متوقف می‌شوند."),
                confirm_ok="Disable" if en else "غیرفعال‌کردن"))
        else:
            menu_items.append(menu_action(
                csrf, "/admin/nodes/gateways/%s/enable" % gid,
                "Enable gateway" if en else "فعال‌کردن سرور نود"))
        if gw["credential_hash"] and \
                gw["approval_status"] == "approved":
            menu_items.append(menu_action(
                csrf,
                "/admin/nodes/gateways/%s/rotate-credential" % gid,
                "Rotate credential" if en else "تعویض کلید اتصال",
                confirm=(
                    "Rotate the credential? The new one is delivered "
                    "on the next heartbeat; the old one dies as soon "
                    "as the new one is used." if en else
                    "کلید اتصال چرخانده شود؟ کلید اتصالٔ جدید در "
                    "اتصال خودکار بعدی تحویل می‌شود و قدیمی به محض "
                    "استفاده از جدید از کار می‌افتد."),
                confirm_ok="Rotate" if en else "چرخش"))
        if gw["credential_hash"]:
            menu_items.append(menu_action(
                csrf, "/admin/nodes/gateways/%s/revoke-credential" % gid,
                "Revoke credential" if en else "ابطال کلید اتصال",
                danger=True,
                confirm=(
                    "Revoke the credential now? The gateway can no "
                    "longer heartbeat and needs a new join code."
                    if en else
                    "کلید اتصال همین حالا باطل شود؟ سرور نود دیگر "
                    "اتصال خودکار نمی‌تواند بفرستد و کد اتصال جدید لازم دارد."),
                confirm_ok="Revoke" if en else "ابطال"))
        menu_items.append(
            '<button class="menu-item" type="button" '
            'data-open="update-gw-%s">%s</button>'
            % (gid, "Node update (panel/GitHub)" if en else
               "آپدیت نود (پنل/GitHub)"))
        menu_items.append("")
        menu_items.append(menu_action(
            csrf, "/admin/nodes/gateways/%s/delete" % gid,
            "Delete gateway" if en else "حذف سرور نود",
            danger=True,
            confirm=(
                "Delete this gateway and all logical nodes under it? "
                "Its credential stops working immediately."
                if en else
                "این سرور نود و همهٔ نودها زیر آن حذف شوند؟ "
                "کلید اتصال‌اش بلافاصله از کار می‌افتد."),
            confirm_ok="Delete" if en else "حذف"))

        node_rows = []
        for node in nodes:
            nid = esc(node["id"])
            sni = _json_list(node["sni_domains"])
            ips = _json_list(node["registered_user_ips"])
            node_badge = (
                '<span class="badge b-active">%s</span>'
                % ("Enabled" if en else "فعال")) if node["enabled"] else (
                '<span class="badge b-disabled">%s</span>'
                % ("Disabled" if en else "غیرفعال"))
            usage = "%s · %s" % (
                "—" if node["last_client_count"] is None
                else node["last_client_count"],
                human_bytes(node["usage_bytes"]))
            node_menu = [
                '<button class="menu-item" type="button" '
                'data-open="edit-node-%s">%s</button>'
                % (nid, "Edit" if en else "ویرایش"),
                '<button class="menu-item" type="button" '
                'data-open="add-user-%s">%s</button>'
                % (nid, "Add assigned user" if en else
                   "افزودن کاربر اختصاص‌یافته"),
            ]
            if node["enabled"]:
                node_menu.append(menu_action(
                    csrf, "/admin/nodes/logical/%s/disable" % nid,
                    "Disable" if en else "غیرفعال‌کردن",
                    confirm=("Disable this logical node?" if en else
                             "این نود غیرفعال شود؟"),
                    confirm_ok="Disable" if en else "غیرفعال‌کردن"))
            else:
                node_menu.append(menu_action(
                    csrf, "/admin/nodes/logical/%s/enable" % nid,
                    "Enable" if en else "فعال‌کردن"))
            node_menu.append("")
            node_menu.append(menu_action(
                csrf, "/admin/nodes/logical/%s/delete" % nid,
                "Delete" if en else "حذف", danger=True,
                confirm=("Delete this logical node?" if en else
                         "این نود حذف شود؟"),
                confirm_ok="Delete" if en else "حذف"))
            node_rows.append(
                '<tr>'
                '<td data-label="%s"><b>%s</b>'
                '<span class="sub mono">%s</span></td>'
                '<td data-label="%s">%s</td>'
                '<td data-label="%s">%s</td>'
                '<td data-label="%s"><span class="mono">%s</span>'
                '<span class="sub">%s</span></td>'
                '<td data-label="%s"><span class="mono">%s</span>'
                '<span class="sub">%s</span></td>'
                '<td data-label="%s" class="usage-cell">'
                '<span class="mono">%s</span></td>'
                '<td class="actions-cell">%s</td></tr>'
                % ("Logical node / tenant" if en else "نود / بخش",
                   esc(node["name"]), esc(node["tenant_id"]),
                   "Status" if en else "وضعیت", node_badge,
                   "Plan" if en else "پلن",
                   esc(plan_label(node["plan"], lang)),
                   "SNI domains" if en else "دامنه‌های سرویس",
                   esc(", ".join(sni[:3]) or "—"),
                   (("%d domain(s)" % len(sni)) if en
                    else ("%d دامنه" % len(sni))),
                   "Registered user IPs" if en else "IPهای ثبت‌شدهٔ کاربران",
                   esc(", ".join(ips[:3]) or "—"),
                   (("%d IP/CIDR" % len(ips)) if en
                    else ("%d IP/CIDR" % len(ips))),
                   "Usage (clients · traffic)" if en else
                   "مصرف (کلاینت · ترافیک)", esc(usage),
                   dots_menu(node_menu)))
            modals.append(modal(
                "edit-node-%s" % nid,
                ("Edit logical node" if en else "ویرایش نود"),
                '<form method="post" '
                'action="/admin/nodes/logical/%s/edit">%s%s'
                '<div class="form-foot">'
                '<button class="btn ghost" type="button" data-close>%s'
                '</button>'
                '<button class="btn" type="submit">%s</button>'
                '</div></form>'
                % (nid, csrf_field(csrf),
                   _node_form_fields(lang, {
                       "name": node["name"],
                       "tenant_id": node["tenant_id"],
                       "plan": node["plan"],
                       "sni_domains": "\n".join(sni),
                       "registered_user_ips": "\n".join(ips),
                   }),
                   "Cancel" if en else "لغو",
                   "Save" if en else "ذخیره"),
                lang=lang))
        for node in nodes:
            nid = esc(node["id"])
            modals.append(modal(
                "add-user-%s" % nid,
                ("Add assigned user — %s" % node["name"]) if en else
                ("افزودن کاربر اختصاص‌یافته — %s" % node["name"]),
                '<form method="post" action="/admin/nodes/users/new">%s'
                '<input type="hidden" name="node_id" value="%s">%s'
                '<div class="form-foot">'
                '<button class="btn ghost" type="button" data-close>%s'
                '</button>'
                '<button class="btn" type="submit">%s</button>'
                '</div></form>'
                % (csrf_field(csrf), nid,
                   _user_form_fields(lang, {"plan": node["plan"]}),
                   "Cancel" if en else "لغو",
                   "Add user" if en else "افزودن کاربر"),
                lang=lang))
            for user in users_by_node.get(node["id"], []):
                cap_gb = (user["traffic_cap_bytes"] or 0) / float(1024 ** 3)
                expires_value = ""
                if user["expires_at"]:
                    expires_value = datetime.fromtimestamp(
                        int(user["expires_at"]), TEHRAN).strftime(
                        "%Y-%m-%dT%H:%M")
                modals.append(modal(
                    "edit-user-%s" % esc(user["id"]),
                    ("Edit assigned user" if en else
                     "ویرایش کاربر اختصاص‌یافته"),
                    '<form method="post" '
                    'action="/admin/nodes/users/%s/edit">%s%s%s'
                    '<div class="form-foot">'
                    '<button class="btn ghost" type="button" data-close>%s'
                    '</button>'
                    '<button class="btn" type="submit">%s</button>'
                    '</div></form>'
                    % (esc(user["id"]), csrf_field(csrf),
                       _user_form_fields(lang, {
                           "customer": user["customer"],
                           "username": user["username"],
                           "plan": user["plan"],
                           "registered_ip": user["registered_ip"],
                           "traffic_cap_gb": ("%g" % cap_gb)
                           if cap_gb else "0",
                           "max_clients": user["max_clients"] or 0,
                           "expires_at_input": expires_value,
                           "download_enabled": (
                               1 if user_download_enabled(user)
                               else 0),
                           "note": user["note"],
                           "traffic_reset_cycle":
                               user["traffic_reset_cycle"],
                           "custom_policies": (
                               user["custom_policies"]
                               if "custom_policies" in user.keys()
                               else ""),
                           "reset_usage_action":
                               "/admin/nodes/users/%s/reset-usage"
                               % user["id"],
                       }),
                       _reg_password_note(
                           app, conn, user, lang,
                           "/admin/nodes/users/%s/regen-reg-password"
                           % esc(user["id"])),
                       "Cancel" if en else "لغو",
                       "Save" if en else "ذخیره"),
                    lang=lang))
        modals.append(modal(
            "add-node-%s" % gid,
            ("Add logical node" if en else "افزودن نود"),
            '<form method="post" action="/admin/nodes/logical/new">%s'
            '<input type="hidden" name="gateway_id" value="%s">%s'
            '<div class="form-foot">'
            '<button class="btn ghost" type="button" data-close>%s</button>'
            '<button class="btn" type="submit">%s</button>'
            '</div></form>'
            % (csrf_field(csrf), gid, _node_form_fields(lang),
               "Cancel" if en else "لغو",
               "Add logical node" if en else "افزودن نود"),
            lang=lang))


        domain_ip = gw["domain"] or gw["last_reported_domain"] or "—"
        server_ip = gw["server_ip"] or gw["last_reported_ip"] or "—"
        pending_html = ""
        if gw["approval_status"] == "pending_approval":
            pending_html = (
                '<div class="alert warn"><b>%s</b><br>'
                '<span class="mono">%s · %s</span><br>%s: %s · %s: %s · '
                '%s: %s'
                '<div style="display:flex;gap:8px;flex-wrap:wrap;'
                'margin-top:10px">'
                '<form method="post" '
                'action="/admin/nodes/gateways/%s/approve">%s'
                '<button class="btn small" type="submit"%s>%s</button>'
                '</form>'
                '<form method="post" '
                'action="/admin/nodes/gateways/%s/reject">%s'
                '<button class="btn danger small" type="submit"%s>%s'
                '</button></form></div></div>'
                % ("Pending approval — no user/plan config is delivered "
                   "and the end-user service is inactive until you "
                   "approve this instance." if en else
                   "در انتظار تأیید — تا وقتی این نصب را تأیید نکنید، "
                   "تنظیمات کاربر/پلن تحویل نمی‌شود و سرویس کاربر نهایی "
                   "فعال نیست.",
                   esc(server_ip), esc(domain_ip),
                   "Version" if en else "نسخه", esc(gw["version"] or "—"),
                   "Instance" if en else "نصب",
                   esc(gw["instance_id"] or "—"),
                   "Join requested" if en else "زمان درخواست اتصال",
                   esc(fmt_ts(gw["join_requested_at"])),
                   gid, csrf_field(csrf),
                   confirm_attrs(
                       "Approve this gateway instance? The final "
                       "credential and config are delivered on its "
                       "next heartbeat." if en else
                       "این نصب سرور نود تأیید شود؟ کلید اتصالٔ نهایی و "
                       "تنظیمات در اتصال خودکار بعدی تحویل می‌شود.",
                       "Approve gateway" if en else "تأیید سرور نود",
                       "Approve" if en else "تأیید"),
                   "Approve" if en else "تأیید",
                   gid, csrf_field(csrf),
                   confirm_attrs(
                       "Reject this gateway instance? No config or "
                       "end-user service will be delivered." if en else
                       "این نصب سرور نود رد شود؟ تنظیمات و سرویس کاربر "
                       "تحویل نمی‌شود.",
                       "Reject gateway" if en else "رد سرور نود",
                       "Reject" if en else "رد", danger=True),
                   "Reject" if en else "رد"))
        elif gw["approval_status"] == "rejected":
            pending_html = alert_html(
                "err",
                "Rejected — issue a new join code to let it request "
                "approval again." if en else
                "ردشده — برای درخواست دوباره، کد اتصال جدید بسازید.")
        error_html = ""
        if gw["last_error"]:
            error_html = alert_html(
                "err", "%s: %s (%s)" % (
                    "Last reported error" if en else "آخرین خطای گزارش‌شده",
                    gw["last_error"], fmt_ts(gw["last_error_at"])))
        health_bits = [gw["last_health_status"] or "—"]
        if gw["cpu_percent"] is not None:
            health_bits.append("CPU %.0f%%" % gw["cpu_percent"])
        if gw["memory_percent"] is not None:
            health_bits.append("RAM %.0f%%" % gw["memory_percent"])
        if gw["disk_percent"] is not None:
            health_bits.append("Disk %.0f%%" % gw["disk_percent"])
        if gw["update_status"]:
            health_bits.append("update: %s" % gw["update_status"])
        if gw["uptime_seconds"] is not None:
            health_bits.append("uptime %s" % ago_text(
                now - int(gw["uptime_seconds"]), now, lang).replace(
                    " ago", "").replace(" پیش", ""))
        if gw["last_health_message"]:
            health_bits.append(gw["last_health_message"])
        health_text = " · ".join(health_bits)
        applied = gw["last_applied_config_version"]
        applied_text = "—" if applied is None else str(applied)
        if applied is not None and int(applied) < int(gw["config_version"]):
            applied_text += (" (stale)" if en else " (قدیمی)")
        user_rows = []
        for node in nodes:
            for user in users_by_node.get(node["id"], []):
                uid = esc(user["id"])
                status = user_status_key(user, now)
                status_labels = {
                    "active": ("Active" if en else "فعال", "b-active"),
                    "disabled": ("Disabled" if en else "غیرفعال",
                                 "b-disabled"),
                    "expired": ("Expired" if en else "منقضی", "b-expired"),
                }
                slabel, scss = status_labels[status]
                cap_text = human_bytes(user["traffic_cap_bytes"]) \
                    if user["traffic_cap_bytes"] else \
                    ("unlimited" if en else "نامحدود")
                user_menu = [
                    '<button class="menu-item" type="button" '
                    'data-open="edit-user-%s">%s</button>'
                    % (uid, "Edit" if en else "ویرایش"),
                ]
                if user["enabled"]:
                    user_menu.append(menu_action(
                        csrf, "/admin/nodes/users/%s/disable" % uid,
                        "Disable" if en else "غیرفعال‌کردن",
                        confirm=("Disable this user? It applies in the "
                                 "next config." if en else
                                 "این کاربر غیرفعال شود؟ در تنظیمات بعدی "
                                 "اعمال می‌شود."),
                        confirm_ok="Disable" if en else "غیرفعال‌کردن"))
                else:
                    user_menu.append(menu_action(
                        csrf, "/admin/nodes/users/%s/enable" % uid,
                        "Enable" if en else "فعال‌کردن"))
                user_menu.append("")
                user_menu.append(menu_action(
                    csrf, "/admin/nodes/users/%s/delete" % uid,
                    "Delete" if en else "حذف", danger=True,
                    confirm=("Delete this assigned user? It applies in "
                             "the next config." if en else
                             "این کاربر حذف شود؟ در تنظیمات بعدی اعمال "
                             "می‌شود."),
                    confirm_ok="Delete" if en else "حذف"))
                user_rows.append(
                    '<tr>'
                    '<td data-label="%s"><b>%s</b>'
                    '<span class="sub">%s</span></td>'
                    '<td data-label="%s">%s'
                    '<span class="sub mono">%s</span></td>'
                    '<td data-label="%s">%s</td>'
                    '<td data-label="%s"><span class="mono">%s</span></td>'
                    '<td data-label="%s">%s'
                    '<span class="sub">%s: %s</span></td>'
                    '<td data-label="%s" class="usage-cell">'
                    '<span class="mono">%s · %s</span></td>'
                    '<td data-label="%s">%s</td>'
                    '<td data-label="%s"><span class="badge %s">%s</span>'
                    '</td>'
                    '<td class="actions-cell">%s</td></tr>'
                    % ("User / customer" if en else "کاربر / مشتری",
                       esc(user["username"]), esc(user["customer"] or "—"),
                       "Logical node" if en else "نود",
                       esc(node["name"]), esc(node["tenant_id"]),
                       "Plan" if en else "پلن",
                       esc(plan_label(user["plan"], lang)),
                       "Registered IP" if en else "IP ثبت‌شده",
                       esc(user["registered_ip"] or "—"),
                       "Cap" if en else "سقف", esc(cap_text),
                       "max clients" if en else "حداکثر کلاینت",
                       user["max_clients"] or
                       ("unlimited" if en else "نامحدود"),
                       "Usage" if en else "مصرف",
                       "—" if user["last_client_count"] is None
                       else user["last_client_count"],
                       esc(human_bytes(user["usage_bytes"])),
                       "Expiry" if en else "انقضا",
                       esc(fmt_ts(user["expires_at"]))
                       if user["expires_at"] else "—",
                       "Status" if en else "وضعیت", scss, slabel,
                       dots_menu(user_menu)))
        users_html = (
            '<h3>%s (%d)</h3>' % (
                "Assigned users" if en else "کاربران اختصاص‌یافته",
                len(user_rows))
            + (('<div class="table-wrap">'
                '<table class="responsive node-table"><thead><tr>'
                '<th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th>'
                '<th>%s</th><th>%s</th><th>%s</th><th></th></tr></thead>'
                '<tbody>%s</tbody></table></div>'
                % ("User / customer" if en else "کاربر / مشتری",
                   "Logical node" if en else "نود",
                   "Plan" if en else "پلن",
                   "Registered IP" if en else "IP ثبت‌شده",
                   "Cap" if en else "سقف",
                   "Usage" if en else "مصرف",
                   "Expiry" if en else "انقضا",
                   "Status" if en else "وضعیت",
                   "".join(user_rows)))
               if user_rows else
               '<div class="empty">%s</div>' % (
                   "No assigned user yet. Add one from a logical "
                   "node's menu." if en else
                   "هنوز کاربر اختصاص‌یافته‌ای نیست. از منوی نود "
                   "اضافه کنید.")))
        gw_events = events_by_gateway.get(gw["id"], [])
        events_html = ""
        if gw_events:
            events_html = (
                '<details class="advanced"><summary>%s</summary>'
                '<div class="table-wrap"><table class="responsive">'
                '<tbody>%s</tbody></table></div></details>'
                % ("Recent events" if en else "رویدادهای اخیر",
                   "".join(
                       '<tr><td data-label="%s">%s</td>'
                       '<td data-label="%s" class="mono">%s</td>'
                       '<td data-label="%s">%s</td></tr>'
                       % ("Time" if en else "زمان", fmt_ts(e["ts"]),
                          "Event" if en else "رویداد", esc(e["event"]),
                          "Details" if en else "جزئیات",
                          esc(e["detail"] or "—"))
                       for e in gw_events)))
        modals.append(modal(
            "update-gw-%s" % gid,
            "Node update" if en else "آپدیت نود",
            '<form method="post" action="/admin/nodes/gateways/%s/'
            'update-latest">%s'
            '<button class="btn" type="submit" style="width:100%%">'
            '%s</button></form>'
            '<p class="muted small">%s</p>'
            '<form method="post" action="/admin/nodes/gateways/%s/'
            'update-directive">%s'
            '<label>%s</label>'
            '<input type="text" name="update_version" dir="ltr" '
            'value="%s" placeholder="1.2.3">'
            '<label>%s</label>'
            '<input type="url" name="update_url" dir="ltr" '
            'value="%s" placeholder="https://github.com/.../'
            'releases/download/...">'
            '<label>SHA-256</label>'
            '<input type="text" name="update_sha256" dir="ltr" '
            'value="%s" maxlength="64">'
            '<p class="muted small">%s</p>'
            '<div class="form-foot">'
            '<button class="btn ghost" type="button" data-close>%s'
            '</button><button class="btn" type="submit">%s</button>'
            '</div></form>'
            % (gid, csrf_field(csrf),
               "⬆ Update to latest version" if en else
               "⬆ آپدیت به آخرین نسخه",
               "One click: the panel fetches the latest release "
               "and its checksum; the server verifies it and "
               "rolls back automatically if anything fails."
               if en else
               "با یک کلیک آخرین نسخه و چک‌سامش گرفته می‌شود؛ "
               "سرور خودش بررسی می‌کند و اگر مشکلی پیش بیاید "
               "خودکار به نسخه قبلی برمی‌گردد.",
               gid, csrf_field(csrf),
               "Version" if en else "نسخه",
               esc(gw["update_version"]),
               "Binary URL (HTTPS)" if en else
               "آدرس باینری (HTTPS)", esc(gw["update_url"]),
               esc(gw["update_sha256"]),
               "The node downloads, verifies SHA-256 and stages "
               "the update; it applies on restart/update command "
               "with rollback. Clear all fields to cancel."
               if en else
               "نود دانلود می‌کند، SHA-256 را بررسی و آپدیت را "
               "آماده می‌کند؛ با restart/دستور update و با rollback "
               "اعمال می‌شود. برای لغو همه را خالی کنید.",
               "Cancel" if en else "لغو",
               "Save" if en else "ذخیره"),
            lang=lang))
        owner_label = ""
        if gw["owner_reseller_id"]:
            owner = get_reseller(conn, gw["owner_reseller_id"])
            owner_label = ('<span class="badge b-pending">%s: %s</span>'
                           % (("Reseller node" if en else "نود نماینده"),
                              esc(owner["username"] if owner else
                                  gw["owner_reseller_id"][:8])))
        else:
            owner_label = ('<span class="badge b-active">%s</span>'
                           % ("Master node" if en else "نود مستر"))
        cards.append(
            '<div class="card">'
             '<div class="page-head"><div><h2>%s %s %s %s</h2>'             '<div class="sub muted small">%s · <span class="mono">%s</span>'
            '</div></div>'
            '<div style="display:flex;gap:8px;align-items:center">'
            '<button class="btn ghost small" type="button" '
            'data-open="add-node-%s">+ %s</button>%s</div></div>'
            '%s%s'
            '<dl>'
            '<dt>%s</dt><dd>%s <span class="muted small">(%s: %s)</span></dd>'
            '<dt>%s</dt><dd>%s</dd>'
            '<dt>%s</dt><dd><span class="mono">%s</span><br>'
            '<span class="mono">%s</span></dd>'
            '<dt>%s</dt><dd>%s</dd>'
            '<dt>%s</dt><dd><span class="mono">%s</span></dd>'
            '<dt>%s</dt><dd>%s</dd>'
            '<dt>%s</dt><dd>%s · %s: %s</dd>'
            '<dt>%s</dt><dd>%s</dd>'
            '<dt>%s</dt><dd>%s</dd>'
            '<dt>%s</dt><dd>%s (%s: %s)</dd>'
            '</dl>'
            '<h3>%s (%d)</h3>%s%s%s'
            '</div>'
            % (esc(gw["name"]), _gateway_badge(gw, now, lang),
               _approval_badge(gw, lang), owner_label,
               "Gateway" if en else "gateway", gid,
               gid, "Logical node" if en else "نود",
               dots_menu(menu_items),
               pending_html, error_html,
               "Status" if en else "وضعیت",
               _gateway_badge(gw, now, lang),
               "last heartbeat" if en else "آخرین اتصال خودکار",
               esc(ago_text(gw["last_heartbeat_at"], now, lang)),
               "Approval" if en else "تأیید", _approval_badge(gw, lang),
               "Domain / IP" if en else "دامنه / IP",
               esc(domain_ip), esc(server_ip),
               "Version" if en else "نسخه", esc(gw["version"] or "—"),
               "Usage (clients · traffic)" if en else
               "مصرف (کلاینت · ترافیک)",
               esc("%s · %s" % (
                   "—" if gw["last_client_count"] is None
                   else gw["last_client_count"],
                   human_bytes(gw["usage_bytes"]))),
               "Health" if en else "سلامت", esc(health_text),
               "Service ports" if en else "پورت‌های سرویس کاربر",
               "DNS 53 · HTTPS/SNI 443 · HTTP 80",
               "management" if en else "مدیریت",
               ("outbound heartbeat, no inbound port needed" if en else
                "اتصال خودکار خروجی، پورت ورودی لازم نیست"),
               "Credential" if en else "کلید اتصال", esc(cred_text),
               "Join code" if en else "کد اتصال", esc(code_text),
               "Config version" if en else "نسخهٔ تنظیمات",
               int(gw["config_version"]),
               "applied" if en else "اعمال‌شده", esc(applied_text),
               "Logical nodes" if en else "نودها", len(nodes),
               ('<div class="table-wrap">'
                '<table class="responsive node-table">'
                '<thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th>'
                '<th>%s</th><th>%s</th><th></th></tr></thead>'
                '<tbody>%s</tbody></table></div>'
                % ("Logical node / tenant" if en else "نود / بخش",
                   "Status" if en else "وضعیت",
                   "Plan" if en else "پلن",
                   "SNI domains" if en else "دامنه‌های سرویس",
                   "Registered user IPs" if en else
                   "IPهای ثبت‌شدهٔ کاربران",
                   "Usage" if en else "مصرف",
                   "".join(node_rows)))
               if nodes else
               '<div class="empty">%s</div>' % (
                   "No logical node on this gateway yet." if en else
                   "هنوز نود روی این سرور نود نیست."),
               users_html, events_html))

    add_gateway_modal = modal(
        "add-gateway-modal",
        "Add gateway" if en else "افزودن سرور نود",
        '<form method="post" action="/admin/nodes/gateways/new">%s'
        '<label>%s *</label>'
        '<input type="text" name="name" required maxlength="80" '
        'placeholder="%s">'
        '<p class="muted small">%s</p>'
        '<div class="form-foot">'
        '<button class="btn ghost" type="button" data-close>%s</button>'
        '<button class="btn" type="submit">%s</button>'
        '</div></form>'
        % (csrf_field(csrf),
           "Gateway name" if en else "نام سرور نود",
           "node-1",
           ("A one-time join code (30 minutes) is shown once after "
            "creation. The gateway connects outbound; no inbound port "
            "is needed. Logical nodes are added under it afterwards."
            if en else
            "بعد از ساخت، کد اتصال یک‌بارمصرف (۳۰ دقیقه‌ای) فقط یک بار "
            "نمایش داده می‌شود. سرور نود خروجی وصل می‌شود و پورت ورودی "
            "لازم ندارد. نودها بعداً زیر آن اضافه می‌شوند."),
           "Cancel" if en else "لغو",
           "Add gateway" if en else "افزودن سرور نود"),
        lang=lang)
    msg = req.query.get("msg", "")
    body = (
        (alert_html("ok", msg_text(req, msg)) if msg in MSG_FA else "")
        + '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div>'
        '<button class="btn" type="button" '
        'data-open="add-gateway-modal">+ %s</button></div>'
        % (t(lang, "nodes"),
           ("Shared gateways and the logical nodes (tenants) on them. "
            "Management is outbound heartbeat; end-user service runs "
            "on DNS 53, HTTPS/SNI 443 and HTTP 80."
            if en else
            "سرورهای نود و نودهای روی آن‌ها. هر سرور خودش به "
            "پنل وصل می‌شود و تنظیمات را خودکار می‌گیرد."),
           "Add gateway" if en else "افزودن سرور نود")
        + '<div class="stats">%s%s%s%s</div>'
        % (stat("Gateways" if en else "سرورهای نود", len(gateways)),
           stat("Online" if en else "آنلاین", online),
           stat("Pending approval" if en else "در انتظار تأیید",
                pending),
           stat("Logical nodes" if en else "نودها", logical_total))
        + ("".join(cards) if cards else
           '<div class="card"><div class="empty">%s</div></div>' % (
               "No gateway yet. Add one to get its join code." if en else
               "هنوز سرور نودی نیست. یکی اضافه کنید تا کد اتصالش را بگیرید."))
        + add_gateway_modal + "".join(modals))
    return respond(req, 200, page(req, t(lang, "nodes"), body,
                                  authed=True, csrf=csrf))


def join_code_shown_page(req, gateway, raw_code, rotated=False):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    minutes = NODE_JOIN_CODE_TTL_SECONDS // 60
    heading = ("New join code" if en else "کد اتصال جدید") if rotated else \
        ("Gateway created" if en else "سرور نود ساخته شد")
    body = (
        '<div class="card"><h1>%s</h1>'
        '<div class="alert warn">%s</div>'
        '<p>%s: <b>%s</b></p>'
        '<div class="keybox">%s</div>'
        '<p class="muted small">%s<br><span class="mono">POST %s'
        '/api/node/join</span></p>'
        '<p class="muted small">%s</p>'
        '<div class="form-foot">'
        '<a class="btn ghost" href="/admin/nodes">%s</a>'
        '<button class="btn" type="button" data-copy="%s" '
        'data-copied="%s">%s</button></div></div>'
        % (esc(heading),
           ("This join code is shown only once and expires in %d "
            "minutes; only its hash is stored. Copy it now."
            % minutes) if en else
           ("این کد اتصال فقط همین یک بار نمایش داده می‌شود و %d دقیقه "
            "دیگر منقضی می‌شود؛ فقط هش آن ذخیره شده است. همین حالا "
            "کپی کنید." % minutes),
           "Gateway" if en else "gateway", esc(gateway["name"]),
           esc(raw_code),
           "Join endpoint (outbound from the gateway; no inbound port "
           "needed):" if en else
           "آدرس اتصال (خروجی از سرور نود؛ پورت ورودی لازم نیست):",
           "https://" + (getattr(req, "host", "") or CONNECT_DOMAIN),
           ("Run the node installer on the server, enter the panel "
            "address above and this code; the node detects its "
            "IP/domain and connects outbound, then waits in pending "
            "approval. Approve it in the Nodes section to deliver "
            "the final credential and config."
            if en else
            "نصاب نود را روی سرور اجرا کنید، آدرس پنل بالا و این کد "
            "را وارد کنید؛ نود IP/دامنه‌اش را خودش تشخیص می‌دهد و "
            "خروجی وصل می‌شود، بعد در انتظار تأیید می‌ماند. در بخش "
            "نودها تأییدش کنید تا کلید اتصالٔ نهایی و تنظیمات تحویل "
            "شود."),
           "Back to nodes" if en else "بازگشت به نودها",
           esc(raw_code),
           "Copied ✓" if en else "کپی شد ✓",
           "Copy code" if en else "کپی کد"))
    return respond(req, 200, page(req, heading, body, authed=True,
                                  csrf=req.csrf_token()))


def _nodes_error(req, message, status=400):
    lang = getattr(req, "lang", "en")
    body = (alert_html("err", message)
            + '<p><a href="/admin/nodes">%s</a></p>'
            % ("Back to nodes" if lang == "en" else "بازگشت به نودها"))
    return respond(req, status, page(
        req, t(lang, "nodes"), body, authed=True, csrf=req.csrf_token()))


def handle_gateway_create(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    name = (req.form.get("name") or "").strip()
    if not name or len(name) > 80:
        return _nodes_error(req, "Gateway name is required (max 80 "
                           "characters)." if en else
                           "نام سرور نود لازم است (حداکثر ۸۰ نویسه).")
    now = app.now()
    gateway_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO gateways(id,name,created_at,updated_at) "
        "VALUES(?,?,?,?)", (gateway_id, name, now, now))
    raw_code = issue_gateway_join_code(app, conn, gateway_id)
    log_node_event(conn, gateway_id, "gateway_created", name, req.ip, now)
    log_node_event(conn, gateway_id, "join_code_issued", "", req.ip, now)
    conn.commit()
    return join_code_shown_page(req, get_gateway(conn, gateway_id),
                                raw_code)



UPDATE_REPO = "RMDxRambod/RMD-Panel"

# --- master panel self-update -------------------------------------
# Every master panel (not reseller panels) checks the public GitHub
# release. Bump PANEL_VERSION on every published build and ship a
# panel-version.json asset with the same version, so older panels
# see the update button.
PANEL_VERSION = "1.0.34"
PANEL_ZIP_ASSET = "RMD-PANEL-Host-cPanel.zip"
_UPDATE_HOSTS = ("github.com", "objects.githubusercontent.com",
                 "release-assets.githubusercontent.com",
                 "api.github.com")


def _version_tuple(value):
    parts = []
    for bit in re.split(r"[^0-9]+", str(value or "")):
        if bit:
            parts.append(int(bit))
    return tuple(parts) or (0,)


def _update_opener(opener=None):
    return opener or (lambda url: urllib.request.urlopen(
        urllib.request.Request(url, headers={
            "User-Agent": "RMD-PANEL",
            "Accept": "application/vnd.github+json"}), timeout=6))


def _safe_update_url(url):
    try:
        parsed = urllib.parse.urlparse(url or "")
    except Exception:
        return False
    return parsed.scheme == "https" and \
        parsed.hostname in _UPDATE_HOSTS


def fetch_panel_update(opener=None):
    """Latest release info for the master panel, or None."""
    open_url = _update_opener(opener)
    try:
        with open_url("https://api.github.com/repos/%s/"
                      "releases/latest" % UPDATE_REPO) as resp:
            release = json.loads(resp.read().decode("utf-8"))
        assets = {a.get("name"): a.get("browser_download_url")
                  for a in release.get("assets") or []
                  if isinstance(a, dict)}
        version = str(release.get("tag_name") or "").lstrip("v")
        version_url = assets.get("panel-version.json") or ""
        if _safe_update_url(version_url):
            with open_url(version_url) as resp:
                info = json.loads(resp.read().decode("utf-8"))
            version = str(info.get("version") or version)
        zip_url = assets.get(PANEL_ZIP_ASSET) or ""
        sums_url = assets.get("SHA256SUMS.txt") or ""
        sha = ""
        if _safe_update_url(sums_url):
            with open_url(sums_url) as resp:
                sums = resp.read().decode("utf-8", "replace")
            for line in sums.splitlines():
                bits = line.split()
                if len(bits) >= 2 and \
                        bits[-1].lstrip("*") == PANEL_ZIP_ASSET and \
                        re.fullmatch(r"[0-9a-fA-F]{64}", bits[0]):
                    sha = bits[0].lower()
        if not version or not _safe_update_url(zip_url):
            return None
        return {"version": version, "current": PANEL_VERSION,
                "available": _version_tuple(version) >
                _version_tuple(PANEL_VERSION),
                "zip_url": zip_url, "sha256": sha,
                "release_url": str(
                    release.get("html_url") or
                    "https://github.com/%s/releases/latest"
                    % UPDATE_REPO),
                "published_at": str(
                    release.get("published_at") or "")}
    except Exception:
        return None


def panel_update_status(app, conn, force=False, opener=None):
    """Cached update status; checks GitHub at most every 6 hours."""
    now = app.now()
    cached = {}
    try:
        cached = json.loads(get_setting(
            conn, "panel_update_latest", "") or "{}")
    except Exception:
        cached = {}
    try:
        checked = int(get_setting(
            conn, "panel_update_checked_at", "0") or 0)
    except ValueError:
        checked = 0
    if force or now - checked >= 6 * 3600 or not cached:
        found = fetch_panel_update(opener)
        set_setting(conn, "panel_update_checked_at", now)
        if found:
            cached = found
            set_setting(conn, "panel_update_latest",
                        json.dumps(found))
        conn.commit()
    if not cached:
        cached = {"version": PANEL_VERSION,
                  "current": PANEL_VERSION, "available": False,
                  "zip_url": "", "sha256": "",
                  "release_url": "https://github.com/%s/"
                  "releases/latest" % UPDATE_REPO,
                  "published_at": ""}
    cached["current"] = PANEL_VERSION
    cached["available"] = _version_tuple(
        cached.get("version")) > _version_tuple(PANEL_VERSION)
    cached["checked_at"] = checked
    return cached


def apply_panel_update(app, conn, opener=None, install_dir=None):
    """Download, verify, back up, install, rollback on failure.

    Only code files from the official zip are replaced; panel-data
    (database/settings) is never touched. Returns (ok, message).
    """
    import hashlib
    import shutil
    import tempfile
    import zipfile
    status = panel_update_status(app, conn, force=True,
                                 opener=opener)
    if not status.get("available"):
        return False, "نسخه تازه‌ای نیست؛ پنل به‌روز است."
    if not status.get("sha256"):
        return False, ("چک‌سام رسمی پیدا نشد؛ آپدیت خودکار "
                       "انجام نشد. از راهنمای دستی استفاده کنید.")
    install_dir = install_dir or os.path.dirname(
        os.path.abspath(__file__))
    if not os.access(install_dir, os.W_OK):
        return False, ("پوشه پنل قابل نوشتن نیست؛ آپدیت خودکار "
                       "روی این هاست ممکن نیست. از راهنمای "
                       "دستی استفاده کنید.")
    open_url = _update_opener(opener)
    try:
        with open_url(status["zip_url"]) as resp:
            payload = resp.read(50 * 1024 * 1024 + 1)
    except Exception:
        return False, "دانلود زیپ رسمی ناموفق بود؛ دوباره تلاش کنید."
    if len(payload) > 50 * 1024 * 1024:
        return False, "حجم زیپ غیرعادی است؛ آپدیت متوقف شد."
    if hashlib.sha256(payload).hexdigest() != status["sha256"]:
        return False, ("SHA256 زیپ با چک‌سام رسمی یکی نیست؛ "
                       "آپدیت متوقف شد و چیزی تغییر نکرد.")
    data_dir = os.path.dirname(os.path.abspath(
        app.cfg["db_path"]))
    backup_dir = os.path.join(data_dir, "backups")
    os.makedirs(backup_dir, exist_ok=True)
    backup_path = os.path.join(
        backup_dir, "rmd-panel-backup-%d.zip" % app.now())
    skip = ("__pycache__", "panel-data", "tmp")
    try:
        with zipfile.ZipFile(backup_path, "w",
                             zipfile.ZIP_DEFLATED) as zf:
            for base, dirs, files in os.walk(install_dir):
                dirs[:] = [d for d in dirs if d not in skip]
                for name in files:
                    full = os.path.join(base, name)
                    zf.write(full, os.path.relpath(
                        full, install_dir))
    except Exception:
        return False, "بکاپ قبل از آپدیت ساخته نشد؛ آپدیت متوقف شد."
    staging = tempfile.mkdtemp(prefix="rmd-update-")
    try:
        import io
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            for info in zf.infolist():
                name = info.filename.replace("\\", "/")
                if name.startswith("/") or ".." in \
                        name.split("/"):
                    continue  # never extract outside staging
                if not name.startswith("panel-host/"):
                    continue
                rel = name[len("panel-host/"):]
                if not rel or rel.split("/")[0] in skip:
                    continue
                target = os.path.join(staging, rel)
                os.makedirs(os.path.dirname(target),
                            exist_ok=True)
                if not name.endswith("/"):
                    with open(target, "wb") as fh:
                        fh.write(zf.read(info))
        for name in ("app.py", "dns_sales.py", "miniapp.py"):
            staged = os.path.join(staging, name)
            if not os.path.exists(staged):
                raise ValueError("missing " + name)
            with open(staged, encoding="utf-8") as fh:
                compile(fh.read(), name, "exec")
        for base, _dirs, files in os.walk(staging):
            for name in files:
                src = os.path.join(base, name)
                rel = os.path.relpath(src, staging)
                dst = os.path.join(install_dir, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
    except Exception:
        # Rollback from the pre-update backup.
        try:
            with zipfile.ZipFile(backup_path) as zf:
                zf.extractall(install_dir)
        except Exception:
            pass
        return False, ("آپدیت خراب شد و به نسخه قبلی برگشت "
                       "(rollback). بکاپ: %s"
                       % os.path.basename(backup_path))
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    # Keep only the newest backup.
    for name in os.listdir(backup_dir):
        if name.startswith("rmd-panel-backup-") and \
                name != os.path.basename(backup_path):
            try:
                os.remove(os.path.join(backup_dir, name))
            except OSError:
                pass
    # Ask Passenger (cPanel Python App) to restart.
    try:
        os.makedirs(os.path.join(install_dir, "tmp"),
                    exist_ok=True)
        with open(os.path.join(install_dir, "tmp",
                               "restart.txt"), "w") as fh:
            fh.write(str(app.now()))
    except OSError:
        pass
    set_setting(conn, "panel_update_latest", json.dumps(
        dict(status, available=False)))
    conn.commit()
    return True, ("✅ پنل به نسخه %s آپدیت شد. اگر صفحه عوض نشد، "
                  "Python App را در cPanel یک بار Restart کنید. "
                  "بکاپ نسخه قبلی نگه داشته شد."
                  % status["version"])


def latest_update_backup(app):
    """Newest pre-update backup zip path, or ""."""
    data_dir = os.path.dirname(os.path.abspath(app.cfg["db_path"]))
    backup_dir = os.path.join(data_dir, "backups")
    try:
        names = [n for n in os.listdir(backup_dir)
                 if n.startswith("rmd-panel-backup-")
                 and n.endswith(".zip")]
    except OSError:
        return ""
    if not names:
        return ""
    return os.path.join(backup_dir, sorted(names)[-1])


def rollback_panel_update(app, conn, install_dir=None):
    """Manually restore the newest pre-update backup zip.

    Only code files are restored (panel-data/database untouched);
    entries are path-checked and the core modules compile-checked
    in staging before anything is copied over. Returns (ok, msg).
    """
    import shutil
    import tempfile
    import zipfile
    backup_path = latest_update_backup(app)
    if not backup_path:
        return False, ("بکاپ آپدیت قبلی پیدا نشد؛ برگشت دستی "
                       "ممکن نیست.")
    install_dir = install_dir or os.path.dirname(
        os.path.abspath(__file__))
    if not os.access(install_dir, os.W_OK):
        return False, "پوشه پنل قابل نوشتن نیست؛ برگشت ممکن نیست."
    skip = ("__pycache__", "panel-data", "tmp")
    staging = tempfile.mkdtemp(prefix="rmd-rollback-")
    try:
        with zipfile.ZipFile(backup_path) as zf:
            for info in zf.infolist():
                name = info.filename.replace("\\", "/")
                if name.startswith("/") or ".." in name.split("/"):
                    continue
                if not name or name.split("/")[0] in skip:
                    continue
                target = os.path.join(staging, name)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                if not name.endswith("/"):
                    with open(target, "wb") as fh:
                        fh.write(zf.read(info))
        for name in ("app.py", "dns_sales.py", "miniapp.py"):
            staged = os.path.join(staging, name)
            if not os.path.exists(staged):
                return False, ("بکاپ ناقص است (%s نیست)؛ چیزی "
                               "تغییر نکرد." % name)
            with open(staged, encoding="utf-8") as fh:
                compile(fh.read(), name, "exec")
        for base, _dirs, files in os.walk(staging):
            for name in files:
                src = os.path.join(base, name)
                rel = os.path.relpath(src, staging)
                dst = os.path.join(install_dir, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
    except Exception as exc:
        return False, "برگشت ناموفق بود: %s" % exc
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    try:
        os.makedirs(os.path.join(install_dir, "tmp"), exist_ok=True)
        with open(os.path.join(install_dir, "tmp", "restart.txt"),
                  "w") as fh:
            fh.write(str(app.now()))
    except OSError:
        pass
    return True, ("✅ پنل به بکاپ قبل از آپدیت برگشت (%s). اگر صفحه "
                  "عوض نشد، Python App را در cPanel یک بار Restart "
                  "کنید." % os.path.basename(backup_path))


def handle_panel_update(app, req, conn):
    lang = getattr(req, "lang", "fa")
    en = lang == "en"
    message = ""
    if req.method == "POST":
        action = (req.form.get("action") or "").strip()
        if action == "check":
            panel_update_status(app, conn, force=True)
            message = "بررسی نسخه انجام شد."
        elif action == "apply":
            _ok, message = apply_panel_update(app, conn)
        elif action == "auto-toggle":
            set_setting(conn, "auto_update_enabled",
                        "1" if req.form.get("auto_update_enabled")
                        else "0")
            conn.commit()
            message = ("آپدیت خودکار فعال شد؛ در بررسی دوره‌ای "
                       "ریلیز رسمی نصب می‌شود."
                       if req.form.get("auto_update_enabled")
                       else "آپدیت خودکار خاموش شد.")
        elif action == "rollback":
            _ok, message = rollback_panel_update(app, conn)
    status = panel_update_status(app, conn)
    csrf = req.csrf_token()
    avail = bool(status.get("available"))
    head = ("⬆ آپدیت تازه پنل: نسخه %s" % esc(status["version"])
            if avail else "✅ پنل به‌روز است")
    body = (
        '<div class="page-head"><h1>⬆ آپدیت پنل مستر</h1></div>'
        + (alert_html("ok", message) if message else "")
        + '<div class="card"><h2>%s</h2>'
          '<p>نسخه فعلی: <b>%s</b> · آخرین نسخه رسمی: <b>%s</b></p>'
          '%s'
          '<form method="post" action="/admin/update">%s'
          '<button class="btn" name="action" value="check">'
          '🔄 بررسی نسخه تازه</button> %s</form>'
          '<p class="muted small">منبع رسمی: <a href="%s" '
          'target="_blank" rel="noopener">GitHub Releases</a>%s'
          '</p></div>'
        % (esc(head), esc(PANEL_VERSION),
           esc(status.get("version") or PANEL_VERSION),
           ('<p>SHA256 زیپ رسمی: <span class="mono">%s</span></p>'
            % esc(status["sha256"])) if status.get("sha256")
           else "",
           csrf_field(csrf),
           ('<button class="btn" name="action" value="apply" '
            'onclick="return confirm(\'آپدیت خودکار با بکاپ و '
            'بررسی SHA256 انجام شود؟\')">⬆ آپدیت خودکار امن'
            '</button>' if avail else ""),
           esc(status.get("release_url") or ""),
           (' · <a href="%s">دانلود زیپ رسمی</a>'
            % esc(status["zip_url"]))
           if status.get("zip_url") else "")
        + '<div class="card"><h2>آپدیت خودکار چطور امن است؟</h2>'
          '<ol>'
          '<li>زیپ فقط از ریلیز رسمی GitHub دانلود می‌شود.</li>'
          '<li>SHA256 زیپ با چک‌سام رسمی بررسی می‌شود؛ یکی '
          'نباشد چیزی تغییر نمی‌کند.</li>'
          '<li>قبل از آپدیت از فایل‌های پنل بکاپ گرفته می‌شود '
          '(فقط آخرین بکاپ می‌ماند).</li>'
          '<li><span class="mono">panel-data</span> و تنظیمات و '
          'دیتابیس دست نمی‌خورند.</li>'
          '<li>اگر نصب خراب شود، خودکار به نسخه قبلی برمی‌گردد '
          '(rollback).</li></ol></div>'
        + ('<div class="card"><h2>آپدیت خودکار و برگشت دستی</h2>'
           '<form method="post" action="/admin/update">%s'
           '<label class="check"><input type="checkbox" '
           'name="auto_update_enabled"%s> آپدیت خودکار پنل</label> '
           '<button class="btn ghost small" name="action" '
           'value="auto-toggle">ذخیره</button></form>'
           '<p class="muted small">دوره‌ای بررسی می‌شود و فقط '
           'ریلیز رسمی با چک‌سام نصب می‌شود.</p>%s</div>'
           % (csrf_field(csrf),
              " checked" if get_bool_setting(
                  conn, "auto_update_enabled", False) else "",
              ('<form method="post" action="/admin/update">%s'
               '<button class="btn danger small" name="action" '
               'value="rollback" onclick="return confirm('
               '\'به بکاپ قبل از آپدیت برگردیم؟\')">'
               '↩ برگشت به بکاپ آپدیت قبلی (%s)</button></form>'
               % (csrf_field(csrf),
                  esc(os.path.basename(latest_update_backup(app)))))
              if latest_update_backup(app) else
              '<p class="muted small">بکاپ آپدیت قبلی وجود ندارد؛ '
              'برگشت دستی ممکن نیست.</p>'))
        + '<div class="card"><h2>اگر آپدیت خودکار ممکن نبود '
          '(دستی)</h2><ol>'
          '<li>از پوشه پنل و <span class="mono">panel-data'
          '</span> بکاپ بگیرید.</li>'
          '<li>زیپ رسمی را از لینک بالا دانلود کنید و SHA256 '
          'آن را با مقدار بالا مقایسه کنید.</li>'
          '<li>در File Manager هاست، زیپ را روی پوشه اپ Extract '
          'کنید؛ <span class="mono">panel-data</span> را حذف '
          'نکنید.</li>'
          '<li>در cPanel ← Setup Python App دکمه Restart را '
          'بزنید.</li>'
          '<li>اگر مشکلی بود، بکاپ را برگردانید و دوباره '
          'Restart کنید.</li></ol></div>')
    return respond(req, 200, page(req, "آپدیت پنل", body,
                                  authed=True, csrf=csrf))





def fetch_latest_release_update(arch, opener=None):
    """Latest GitHub release directive for one arch, or None.

    Returns (version, url, sha256) for the matching linux binary,
    with the checksum taken from the release SHA256SUMS.txt. The
    agent still downloads and verifies the checksum itself and the
    staged update rolls back on a failed health check.
    """
    arch = arch if arch in ("amd64", "arm64") else "amd64"
    asset = "rmd-panel-linux-" + arch
    open_url = opener or (
        lambda url: urllib.request.urlopen(
            urllib.request.Request(
                url, headers={"User-Agent": "RMD-PANEL",
                              "Accept": "application/vnd.github+json"}),
            timeout=10))
    try:
        with open_url(
                "https://api.github.com/repos/%s/releases/latest"
                % UPDATE_REPO) as resp:
            release = json.loads(resp.read().decode("utf-8"))
        version = str(release.get("tag_name") or "")[:64]
        assets = {a.get("name"): a.get("browser_download_url")
                  for a in release.get("assets") or []
                  if isinstance(a, dict)}
        url = assets.get(asset) or ""
        sums_url = assets.get("SHA256SUMS.txt") or ""
        if not version or not url.startswith("https://") \
                or not sums_url.startswith("https://"):
            return None
        with open_url(sums_url) as resp:
            sums = resp.read().decode("utf-8", "replace")
    except Exception:
        return None
    for line in sums.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].lstrip("*") == asset \
                and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            return version, url, parts[0].lower()
    return None


def public_server_status_page(app, req, conn, owner_reseller_id=""):
    """Public buyer status: server(s), online/offline, nothing else.

    No node wording, no names, no IPs, no numbers beyond the plain
    server label. Scoped to the master servers, or to one
    reseller's own servers on their custom domain.
    """
    rows = conn.execute(
        "SELECT * FROM gateways WHERE enabled=1 AND "
        "approval_status='approved' AND owner_reseller_id=? "
        "ORDER BY created_at", (owner_reseller_id,)).fetchall()
    if not rows and owner_reseller_id:
        rows = conn.execute(
            "SELECT * FROM gateways WHERE enabled=1 AND "
            "approval_status='approved' AND owner_reseller_id='' "
            "ORDER BY created_at").fetchall()
    now = app.now()
    en = getattr(req, "lang", "fa") == "en"
    word = ("Servers" if len(rows) != 1 else "Server") if en else \
        ("سرورها" if len(rows) != 1 else "سرور")
    items = []
    for index, gw in enumerate(rows, 1):
        online = gateway_online(gw, now)
        label = word if len(rows) == 1 else "%s %d" % (word, index)
        state = ("online" if online else "offline") if en else \
            ("آنلاین" if online else "آفلاین")
        items.append(
            '<div class="status-row"><span class="dot %s"></span>'
            '<span>%s</span><strong>%s</strong></div>'
            % ("on" if online else "off", esc(label), esc(state)))
    if not items:
        items.append(
            '<div class="status-row"><span class="dot off"></span>'
            '<span>%s</span><strong>%s</strong></div>'
            % (esc(word), "offline" if en else "آفلاین"))
    title = "Server status" if en else "وضعیت سرورها"
    body = (
        '<style>.status-wrap{max-width:420px;margin:8vh auto;'
        'padding:0 16px}.status-card{background:var(--card,#111);'
        'border:1px solid var(--line,#333);border-radius:18px;'
        'padding:22px}.status-row{display:flex;align-items:center;'
        'gap:10px;padding:12px 2px;border-top:1px solid '
        'var(--line,#333)}.status-row:first-of-type{border-top:0}'
        '.status-row strong{margin-inline-start:auto}'
        '.dot{width:11px;height:11px;border-radius:50%%;flex:none}'
        '.dot.on{background:#22c55e;box-shadow:0 0 10px #22c55e88}'
        '.dot.off{background:#ef4444;box-shadow:0 0 10px #ef444488}'
        '</style><div class="status-wrap"><div class="status-card">'
        '<h1>%s</h1>%s</div></div>' % (esc(title), "".join(items)))
    return respond(req, 200, page(req, title, body))


def handle_gateway_action(app, req, conn, gateway_id, action):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    gateway = get_gateway(conn, gateway_id)
    if gateway is None:
        return _nodes_error(req, "Gateway not found." if en else
                           "سرور نود پیدا نشد.", status=404)
    now = app.now()
    if action == "join-code":
        raw_code = issue_gateway_join_code(app, conn, gateway_id)
        log_node_event(conn, gateway_id, "join_code_issued", "",
                       req.ip, now)
        conn.commit()
        return join_code_shown_page(req, gateway, raw_code, rotated=True)
    if action == "approve":
        if gateway["approval_status"] != "pending_approval":
            return _nodes_error(
                req, "This gateway is not pending approval." if en else
                "این سرور نود در انتظار تأیید نیست.")
        # Secure rotation: a fresh final credential replaces any old
        # one now; it is delivered via the provisional heartbeat and
        # the provisional dies when the final is first used.
        final_credential = new_gateway_credential()
        conn.execute(
            "UPDATE gateways SET approval_status='approved',"
            "approved_at=?,rejected_at=NULL,credential_hash=?,"
            "pending_credential_enc=? WHERE id=?",
            (now, node_secret_hash(final_credential),
             encrypt_secret(app, final_credential), gateway_id))
        ensure_gateway_logical_node(conn, gateway, now)
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "approved",
                       "instance=%s ip=%s domain=%s" % (
                           gateway["instance_id"] or "-",
                           gateway["last_reported_ip"] or "-",
                           gateway["last_reported_domain"] or "-"),
                       req.ip, now)
        conn.commit()
        return redirect(req, "/admin/nodes?msg=gateway_approved")
    if action == "reject":
        if gateway["approval_status"] != "pending_approval":
            return _nodes_error(
                req, "This gateway is not pending approval." if en else
                "این سرور نود در انتظار تأیید نیست.")
        conn.execute(
            "UPDATE gateways SET approval_status='rejected',"
            "rejected_at=?,pending_credential_enc='',"
            "provisional_credential_enc='' WHERE id=?",
            (now, gateway_id))
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "rejected",
                       "instance=%s ip=%s domain=%s" % (
                           gateway["instance_id"] or "-",
                           gateway["last_reported_ip"] or "-",
                           gateway["last_reported_domain"] or "-"),
                       req.ip, now)
        conn.commit()
        return redirect(req, "/admin/nodes?msg=gateway_rejected")
    if action == "revoke-join-code":
        conn.execute(
            "UPDATE gateway_join_codes SET revoked_at=? "
            "WHERE gateway_id=? AND used_at IS NULL AND revoked_at IS NULL",
            (now, gateway_id))
        log_node_event(conn, gateway_id, "join_code_revoked", "",
                       req.ip, now)
        conn.commit()
        return redirect(req, "/admin/nodes?msg=gateway_join_code_revoked")
    if action == "rotate-credential":
        if gateway["approval_status"] != "approved" or \
                not gateway["credential_hash"]:
            return _nodes_error(
                req, "Only an approved gateway credential can be "
                "rotated." if en else
                "فقط کلید اتصالٔ سرور نود تأییدشده قابل چرخش است.")
        new_credential = new_gateway_credential()
        conn.execute(
            "UPDATE gateways SET prev_credential_hash="
            "credential_hash,credential_hash=?,"
            "pending_credential_enc=?,credential_rotated_at=? "
            "WHERE id=?",
            (node_secret_hash(new_credential),
             encrypt_secret(app, new_credential), now, gateway_id))
        log_node_event(conn, gateway_id, "credential_rotation_started",
                       "", req.ip, now)
        conn.commit()
        return redirect(
            req, "/admin/nodes?msg=gateway_credential_rotated")
    if action == "update-latest":
        found = fetch_latest_release_update(gateway["arch"] or "")
        if not found:
            return _nodes_error(
                req, "Could not fetch the latest release. "
                "Try again or use the manual form." if en else
                "دریافت آخرین نسخه ممکن نشد؛ دوباره تلاش کنید "
                "یا از فرم دستی استفاده کنید.")
        version, url, sha = found
        conn.execute(
            "UPDATE gateways SET update_version=?,update_url=?,"
            "update_sha256=?,update_status='' WHERE id=?",
            (version, url, sha, gateway_id))
        log_node_event(conn, gateway_id, "update_directive_set",
                       version, req.ip, now)
        conn.commit()
        return redirect(req, "/admin/nodes?msg=saved")
    if action == "update-directive":
        version = (req.form.get("update_version") or "").strip()[:64]
        url = (req.form.get("update_url") or "").strip()[:500]
        sha = (req.form.get("update_sha256") or "").strip().lower()
        if version or url or sha:
            if not version or not url.startswith("https://") or \
                    not re.fullmatch(r"[0-9a-f]{64}", sha):
                return _nodes_error(
                    req, "Update needs a version, an HTTPS URL "
                    "and a SHA-256." if en else
                    "آپدیت به نسخه، آدرس HTTPS و SHA-256 نیاز دارد.")
        conn.execute(
            "UPDATE gateways SET update_version=?,update_url=?,"
            "update_sha256=?,update_status='' WHERE id=?",
            (version, url, sha, gateway_id))
        log_node_event(conn, gateway_id, "update_directive_set",
                       version, req.ip, now)
        conn.commit()
        return redirect(req, "/admin/nodes?msg=saved")
    if action == "revoke-credential":
        conn.execute(
            "UPDATE gateways SET credential_hash='',"
            "prev_credential_hash='',"
            "provisional_credential_hash='',"
            "provisional_credential_enc='',pending_credential_enc='',"
            "approval_status='awaiting_join' WHERE id=?",
            (gateway_id,))
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "credential_revoked", "",
                       req.ip, now)
        conn.commit()
        return redirect(req, "/admin/nodes?msg=gateway_credential_revoked")
    if action in ("enable", "disable"):
        conn.execute("UPDATE gateways SET enabled=? WHERE id=?",
                     (1 if action == "enable" else 0, gateway_id))
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "gateway_" + action + "d", "",
                       req.ip, now)
        conn.commit()
        return redirect(req, "/admin/nodes?msg=gateway_%sd" % action)
    if action == "delete":
        log_node_event(conn, gateway_id, "gateway_deleted",
                       gateway["name"], req.ip, now)
        for _uid in [r[0] for r in conn.execute(
                "SELECT id FROM node_users WHERE node_id IN "
                "(SELECT id FROM nodes WHERE gateway_id=?)",
                (gateway_id,)).fetchall()]:
            end_reseller_user_billing(conn, _uid, now)
        conn.execute(
            "DELETE FROM node_users WHERE node_id IN "
            "(SELECT id FROM nodes WHERE gateway_id=?)", (gateway_id,))
        conn.execute(
            "DELETE FROM reseller_nodes WHERE node_id IN "
            "(SELECT id FROM nodes WHERE gateway_id=?)", (gateway_id,))
        conn.execute("DELETE FROM nodes WHERE gateway_id=?", (gateway_id,))
        conn.execute("DELETE FROM gateway_join_codes WHERE gateway_id=?",
                     (gateway_id,))
        conn.execute("DELETE FROM gateways WHERE id=?", (gateway_id,))
        conn.commit()
        return redirect(req, "/admin/nodes?msg=gateway_deleted")
    return _nodes_error(req, "Invalid action." if en else "عملیات نامعتبر.",
                        status=404)


def _parse_list_field(raw, limit):
    items = []
    for part in re.split(r"[\s,;]+", raw or ""):
        part = part.strip()
        if part and part not in items:
            items.append(part)
    return items[:limit + 1]  # caller rejects when over the limit


def parse_logical_node_form(req, existing=None):
    """Return (values, error_message_or_None) for add/edit forms."""
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    form = req.form
    name = (form.get("name") or "").strip()
    if not name or len(name) > 80:
        return None, ("Logical node name is required (max 80 characters)."
                      if en else
                      "نام نود لازم است (حداکثر ۸۰ نویسه).")
    tenant_id = (form.get("tenant_id") or "").strip().lower()
    if not tenant_id and existing is not None:
        tenant_id = existing["tenant_id"]
    if tenant_id and not re.match(r"^[a-z0-9][a-z0-9_-]{0,63}$",
                                  tenant_id):
        return None, ("Tenant ID must be lowercase letters, digits, "
                      "'-' or '_' (max 64)." if en else
                      "شناسهٔ بخش باید حروف کوچک انگلیسی، عدد، «-» یا "
                      "«_» باشد (حداکثر ۶۴ نویسه).")
    plan = normalize_plan(form.get("plan") or "gaming")
    if plan is None:
        return None, "Invalid plan." if en else "پلن معتبر نیست."
    sni_domains = []
    for raw_domain in _parse_list_field(form.get("sni_domains"), 100):
        domain = normalize_domain(raw_domain)
        if not valid_domain(domain):
            return None, (("Invalid SNI domain: %s" % raw_domain) if en
                          else ("دامنهٔ سرویس معتبر نیست: %s" % raw_domain))
        if domain not in sni_domains:
            sni_domains.append(domain)
    if len(sni_domains) > 100:
        return None, ("At most 100 SNI domains." if en else
                      "حداکثر ۱۰۰ دامنهٔ سرویس.")
    registered_ips = []
    for raw_ip in _parse_list_field(form.get("registered_user_ips"), 500):
        try:
            if "/" in raw_ip:
                canonical = ipaddress.ip_network(
                    raw_ip, strict=False).compressed
            else:
                canonical = ipaddress.ip_address(raw_ip).compressed
        except Exception:
            return None, (("Invalid registered user IP/CIDR: %s" % raw_ip)
                          if en else
                          ("IP/CIDR ثبت‌شده معتبر نیست: %s" % raw_ip))
        if canonical not in registered_ips:
            registered_ips.append(canonical)
    if len(registered_ips) > 500:
        return None, ("At most 500 registered user IPs." if en else
                      "حداکثر ۵۰۰ IP ثبت‌شدهٔ کاربر.")
    return {
        "name": name, "tenant_id": tenant_id, "plan": plan,
        "sni_domains": sni_domains,
        "registered_user_ips": registered_ips,
    }, None


def _tenant_id_taken(conn, tenant_id, exclude_node_id=None):
    row = conn.execute("SELECT id FROM nodes WHERE tenant_id=?",
                       (tenant_id,)).fetchone()
    return bool(row) and row["id"] != exclude_node_id


def handle_logical_node_create(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    gateway_id = (req.form.get("gateway_id") or "").strip()
    gateway = get_gateway(conn, gateway_id)
    if gateway is None:
        return _nodes_error(req, "Gateway not found." if en else
                           "سرور نود پیدا نشد.", status=404)
    values, error = parse_logical_node_form(req)
    if error:
        return _nodes_error(req, error)
    if not values["tenant_id"]:
        slug = re.sub(r"[^a-z0-9]+", "-", values["name"].lower()).strip("-")
        values["tenant_id"] = slug[:48] or \
            ("tenant-" + secrets.token_hex(4))
    if _tenant_id_taken(conn, values["tenant_id"]):
        return _nodes_error(
            req, "This tenant ID is already used by another logical node."
            if en else
            "این شناسهٔ بخش قبلاً برای نود دیگری استفاده شده است.")
    now = app.now()
    try:
        conn.execute(
            "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
            "sni_domains,registered_user_ips,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), gateway_id, values["tenant_id"],
             values["name"], values["plan"],
             json.dumps(values["sni_domains"]),
             json.dumps(values["registered_user_ips"]), now, now))
        conn.execute(
            "UPDATE gateways SET default_node_done=1 WHERE id=?",
            (gateway_id,))
    except sqlite3.IntegrityError:
        conn.rollback()
        return _nodes_error(
            req, "This tenant ID is already used by another logical node."
            if en else
            "این شناسهٔ بخش قبلاً برای نود دیگری استفاده شده است.")
    bump_gateway_config(conn, gateway_id, now)
    log_node_event(conn, gateway_id, "logical_node_created",
                   "tenant=%s plan=%s" % (values["tenant_id"],
                                          values["plan"]),
                   req.ip, now)
    conn.commit()
    return redirect(req, "/admin/nodes?msg=node_saved")


def handle_logical_node_action(app, req, conn, node_id, action):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    node = get_logical_node(conn, node_id)
    if node is None:
        return _nodes_error(req, "Logical node not found." if en else
                           "نود پیدا نشد.", status=404)
    now = app.now()
    gateway_id = node["gateway_id"]
    if action == "edit":
        values, error = parse_logical_node_form(req, existing=node)
        if error:
            return _nodes_error(req, error)
        if _tenant_id_taken(conn, values["tenant_id"],
                            exclude_node_id=node_id):
            return _nodes_error(
                req,
                "This tenant ID is already used by another logical node."
                if en else
                "این شناسهٔ بخش قبلاً برای نود دیگری استفاده "
                "شده است.")
        try:
            conn.execute(
                "UPDATE nodes SET name=?,tenant_id=?,plan=?,"
                "sni_domains=?,registered_user_ips=?,updated_at=? "
                "WHERE id=?",
                (values["name"], values["tenant_id"], values["plan"],
                 json.dumps(values["sni_domains"]),
                 json.dumps(values["registered_user_ips"]), now, node_id))
        except sqlite3.IntegrityError:
            conn.rollback()
            return _nodes_error(
                req,
                "This tenant ID is already used by another logical node."
                if en else
                "این شناسهٔ بخش قبلاً برای نود دیگری استفاده "
                "شده است.")
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "logical_node_edited",
                       "tenant=%s" % values["tenant_id"], req.ip, now,
                       node_id=node_id)
        conn.commit()
        return redirect(req, "/admin/nodes?msg=node_saved")
    if action in ("enable", "disable"):
        conn.execute("UPDATE nodes SET enabled=?,updated_at=? WHERE id=?",
                     (1 if action == "enable" else 0, now, node_id))
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "logical_node_" + action + "d",
                       "tenant=%s" % node["tenant_id"], req.ip, now,
                       node_id=node_id)
        conn.commit()
        return redirect(req, "/admin/nodes?msg=node_%sd" % action)
    if action == "delete":
        for _uid in [r[0] for r in conn.execute(
                "SELECT id FROM node_users WHERE node_id=?",
                (node_id,)).fetchall()]:
            end_reseller_user_billing(conn, _uid, now)
        conn.execute("DELETE FROM node_users WHERE node_id=?", (node_id,))
        conn.execute("DELETE FROM reseller_nodes WHERE node_id=?",
                     (node_id,))
        conn.execute("DELETE FROM nodes WHERE id=?", (node_id,))
        conn.execute(
            "UPDATE gateways SET default_node_done=1 WHERE id=?",
            (gateway_id,))
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "logical_node_deleted",
                       "tenant=%s" % node["tenant_id"], req.ip, now,
                       node_id=node_id)
        conn.commit()
        return redirect(req, "/admin/nodes?msg=node_deleted")
    return _nodes_error(req, "Invalid action." if en else "عملیات نامعتبر.",
                        status=404)


def _user_form_fields(lang, values=None, allowed_plans=None,
                      max_clients_cap=1000000):
    en = lang == "en"
    v = values or {}

    def val(name):
        return esc(v.get(name, ""))

    plans = list(PLANS) if allowed_plans is None else \
        normalize_allowed_plans(allowed_plans, allow_empty=True)
    current_plan = normalize_plan(v.get("plan")) or \
        (plans[0] if plans else "")
    plan_options_html = "".join(
        '<option value="%s"%s>%s (%s)</option>'
        % (plan, " selected" if current_plan == plan else "",
           plan_label(plan, lang), plan)
        for plan in plans)
    plan_note = ""
    if allowed_plans is not None and current_plan in PLANS \
            and current_plan not in plans:
        plan_options_html = (
            '<option value="%s" selected>%s (%s)</option>'
            % (esc(current_plan), esc(plan_label(current_plan, lang)),
               "current" if en else "فعلی")) + plan_options_html
        plan_note = '<p class="muted small">%s</p>' % (
            "Current plan is no longer allowed; it is kept unless "
            "you change it, and renewal with it is blocked."
            if en else
            "پلن فعلی دیگر مجاز نیست؛ اگر عوض نشود حفظ می‌شود و "
            "تمدید با آن ممکن نیست.")
    elif not plans:
        plan_options_html = '<option value="">%s</option>' % (
            "No allowed plan" if en else "پلن مجازی ندارید")
        plan_note = '<p class="muted small">%s</p>' % (
            "Ask the admin to allow a plan before adding users."
            if en else
            "برای ساخت کاربر، مدیر باید حداقل یک پلن مجاز تعیین کند.")
    try:
        ip_cap = int(v.get("max_clients") or 1)
    except (TypeError, ValueError):
        ip_cap = 1
    if ip_cap < 1:
        ip_cap = 1
    registered_ip_note = ""
    if "registered_ip" in v:
        registered_ip_note = (
            '<p class="muted small">%s: <span class="mono" dir="ltr">%s'
            '</span><br>%s</p>'
            % ("Registered IP" if en else "IP ثبت‌شده",
               esc(v.get("registered_ip") or "—"),
               "The user registers or changes it from the subscription "
               "link with the registration password." if en else
               "کاربر خودش از لینک اشتراک با رمز ثبت، IP را ثبت یا "
               "عوض می‌کند."))
    # Advanced settings: per-user game download/update routing.
    # Default (and a missing value) is open; only an explicit
    # closed value selects direct.
    download_open = user_download_enabled(v)
    cycle = str(v.get("traffic_reset_cycle") or "")
    cycle_options = "".join(
        '<option value="%s"%s>%s</option>' % (
            value, " selected" if cycle == value else "", label)
        for value, label in (
            ("", "No reset" if en else "بدون ریست خودکار"),
            ("daily", "Daily" if en else "روزانه"),
            ("weekly", "Weekly" if en else "هفتگی"),
            ("monthly", "Monthly" if en else "ماهانه")))
    # Per-user gaming categories: inherit the global plan rules, or
    # an explicit subset of the 17 categories (synced to the node,
    # intersected with the globals there).
    policy_selection = parse_custom_policies(
        v.get("custom_policies"))
    policy_mode = "custom" if policy_selection is not None \
        else "inherit"
    policy_checked = set(policy_selection) \
        if policy_selection is not None else set(PLAN_POLICY_KEYS)
    policy_checks = "".join(
        '<label class="check"><input type="checkbox" '
        'name="custom_policy" value="%s"%s> %s</label>'
        % (key, " checked" if key in policy_checked else "",
           esc(label_en if en else label_fa))
        for key, label_en, label_fa in PLAN_POLICY_CATALOG)
    policies_html = (
        '<div><label>%s</label>'
        '<select name="custom_policies_mode">'
        '<option value="inherit"%s>%s</option>'
        '<option value="custom"%s>%s</option></select></div>'
        '<div class="grid2">%s</div>'
        '<p class="muted small">%s</p>'
        % ("Gaming categories for this user" if en else
           "دسته‌های گیمینگ این کاربر",
           " selected" if policy_mode == "inherit" else "",
           "Inherit global categories" if en else
           "ارث‌بری از دسته‌های سراسری",
           " selected" if policy_mode == "custom" else "",
           "Only the ticked categories" if en else
           "فقط دسته‌های تیک‌خورده",
           policy_checks,
           "A category switched off globally stays off for this "
           "user too. Changes sync to the node on its next "
           "heartbeat." if en else
           "دسته‌ای که سراسری خاموش باشد برای این کاربر هم خاموش "
           "می‌ماند و تغییرها خودکار اعمال می‌شوند."))
    reset_button = ""
    if v.get("reset_usage_action"):
        reset_button = (
            '<div class="form-foot"><button class="btn ghost small" '
            'type="submit" formaction="%s" formnovalidate>%s'
            '</button></div>' % (
                esc(v["reset_usage_action"]),
                "Reset usage" if en else "ریست مصرف"))
    advanced_html = (
        '<details class="advanced"><summary>%s</summary>'
        '<div><label>%s</label>'
        '<select name="download_enabled">'
        '<option value="1"%s>%s</option>'
        '<option value="0"%s>%s</option>'
        '</select></div>'
        '%s'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="text" name="note" maxlength="500" value="%s">'
        '</div>'
        '<div><label>%s</label>'
        '<select name="traffic_reset_cycle">%s</select></div></div>'
        '%s'
        '<p class="muted small">%s</p></details>'
        % ("Advanced settings" if en else "تنظیمات پیشرفته",
           "Game downloads and updates" if en else
           "دانلود و آپدیت بازی",
           " selected" if download_open else "",
           "Open — game downloads/updates go through the service"
           if en else
           "باز — دانلود/آپدیت بازی از مسیر سرویس رد شود",
           "" if download_open else " selected",
           "Closed — game downloads/updates go direct" if en else
           "بسته — دانلود/آپدیت بازی مستقیم برود",
           policies_html,
           "Note" if en else "یادداشت", val("note"),
           "Traffic reset cycle" if en else "چرخهٔ ریست حجم",
           cycle_options, reset_button,
           "Open by default. Closed sends only the game "
           "download/update domains direct; the rest of the game "
           "stays as before. The reset cycle syncs to the node."
           if en else
           "پیش‌فرض باز است. بسته یعنی فقط دامنه‌های دانلود و "
           "آپدیت بازی مستقیم می‌روند و بقیهٔ بازی مثل قبل "
           "می‌ماند. چرخهٔ ریست حجم خودکار اعمال می‌شود."))
    return (
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="text" name="customer" maxlength="80" value="%s"></div>'
        '<div><label>%s *</label>'
        '<input type="text" name="username" dir="ltr" required '
        'maxlength="64" value="%s"></div>'
        '</div>'
        '<div class="grid2">'
        '<div><label>%s</label><select name="plan">%s</select></div>'
        '<div><label>%s</label>'
        '<input type="number" name="traffic_cap_gb" dir="ltr" min="0" '
        'step="any" value="%s"></div>'
        '</div>'
        '%s'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="number" name="max_clients" dir="ltr" '
        'min="1" max="%d" step="1" required value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="datetime-local" name="expires_at_input" value="%s">'
        '</div></div>'
        '%s'
        '<p class="muted small">%s</p>'
        % ("Customer" if en else "مشتری", val("customer"),
           "Username" if en else "نام کاربری", val("username"),
           "Plan" if en else "پلن", plan_options_html + plan_note,
           "Traffic cap (GB, 0 = unlimited)" if en else
           "سقف ترافیک (گیگابایت، ۰ = نامحدود)", val("traffic_cap_gb"),
           registered_ip_note,
           "Number of clients (number of IPs that can be registered)" if en else
           "تعداد کلاینت (تعداد IP های قابل ثبت)",
           max_clients_cap, min(ip_cap, max_clients_cap),
           "Expiry (Tehran time, empty = none)" if en else
           "انقضا (به وقت تهران، خالی = بدون انقضا)",
           val("expires_at_input"),
           advanced_html,
           "Disable/expire/delete applies in the next config the "
           "gateway pulls." if en else
           "غیرفعال/منقضی/حذف در تنظیمات بعدی که سرور نود می‌گیرد "
           "اعمال می‌شود."))


def parse_node_user_form(req, existing_registered_ip="",
                         existing_download_enabled=1,
                         existing_custom_policies=""):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    form = req.form
    customer = (form.get("customer") or "").strip()
    username = (form.get("username") or "").strip()
    if len(customer) > 80:
        return None, ("Customer name is too long." if en else
                      "نام مشتری بیش از حد بلند است.")
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", username):
        return None, ("Username must be letters/digits and . _ - "
                      "(max 64)." if en else
                      "نام کاربری باید حروف/عدد و . _ - باشد "
                      "(حداکثر ۶۴ نویسه).")
    plan = normalize_plan(form.get("plan") or "gaming")
    if plan is None:
        return None, "Invalid plan." if en else "پلن معتبر نیست."
    # Registered IPs are owned by the subscription self-service flow.
    # Ignore any submitted value so create starts empty and edit keeps
    # the IPs already registered by the user.
    registered_ip = existing_registered_ip or ""
    try:
        cap_gb = float(form.get("traffic_cap_gb") or 0)
        raw_clients = str(form.get("max_clients") or "1").strip()
        raw_clients = raw_clients.translate(str.maketrans(
            "۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789"))
        if not re.fullmatch(r"[0-9]+", raw_clients):
            raise ValueError("max_clients must be an integer")
        max_clients = int(raw_clients)
    except (TypeError, ValueError):
        return None, ("Cap and max clients must be numbers." if en else
                      "سقف حجم و تعداد IP قابل ثبت باید عدد باشند.")
    if cap_gb < 0 or cap_gb > 10 ** 6 or max_clients < 1 \
            or max_clients > 1000000:
        return None, ("Cap values are out of range." if en else
                      "مقادیر سقف خارج از محدوده‌اند.")
    try:
        expires_at = parse_expiry_input(form.get("expires_at_input"))
    except ValueError:
        return None, ("Expiry date is not valid." if en else
                      "تاریخ انقضا معتبر نیست.")
    # Advanced download setting. Absent/empty keeps the existing
    # value (open on create, the user's current choice on edit, so
    # an older form can never silently flip it); only an explicit
    # open/closed value changes it.
    raw_download = form.get("download_enabled")
    if raw_download is None or str(raw_download).strip() == "":
        download_enabled = 1 if user_download_enabled(
            {"download_enabled": existing_download_enabled}) else 0
    elif str(raw_download).strip().lower() in (
            "1", "true", "on", "yes", "open"):
        download_enabled = 1
    elif str(raw_download).strip().lower() in (
            "0", "false", "off", "no", "closed"):
        download_enabled = 0
    else:
        return None, ("Download setting is not valid." if en else
                      "تنظیم دانلود معتبر نیست.")
    # Category selection. An absent mode field (older form / bot
    # path) keeps the existing selection untouched.
    raw_mode = form.get("custom_policies_mode")
    if raw_mode is None or str(raw_mode).strip() == "":
        custom_policies = existing_custom_policies or ""
    elif str(raw_mode).strip() == "inherit":
        custom_policies = ""
    elif str(raw_mode).strip() == "custom":
        try:
            custom_policies = normalize_custom_policies_input(
                (getattr(req, "form_multi", {}) or {}).get(
                    "custom_policy", []))
        except ValueError:
            return None, ("Gaming category is not valid." if en
                          else "دستهٔ گیمینگ معتبر نیست.")
    else:
        return None, ("Gaming category mode is not valid." if en
                      else "حالت دسته‌های گیمینگ معتبر نیست.")
    note = (form.get("note") or "").strip()
    if len(note) > 500:
        return None, ("Note is too long." if en else
                      "یادداشت بیش از حد بلند است.")
    cycle = (form.get("traffic_reset_cycle") or "").strip().lower()
    if cycle not in ("", "daily", "weekly", "monthly"):
        return None, ("Traffic reset cycle is not valid." if en else
                      "چرخهٔ ریست حجم معتبر نیست.")
    return {
        "customer": customer, "username": username, "plan": plan,
        "registered_ip": registered_ip,
        "traffic_cap_bytes": int(cap_gb * 1024 ** 3),
        "max_clients": max_clients, "expires_at": expires_at,
        "download_enabled": download_enabled,
        "custom_policies": custom_policies,
        "note": note, "traffic_reset_cycle": cycle,
    }, None


def handle_node_user_create(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    from_users = (req.form.get("return_to") or "") == "users"

    def fail(message, status=400):
        if from_users:
            body = (alert_html("err", message)
                    + '<p><a href="/admin/users">%s</a></p>'
                    % ("Back to users" if en else "بازگشت به کاربران"))
            return respond(req, status, page(
                req, t(lang, "users"), body, authed=True,
                csrf=req.csrf_token()))
        return _nodes_error(req, message, status=status)

    node = get_logical_node(conn, (req.form.get("node_id") or "").strip())
    if node is None:
        return fail("Node not found; pick an active node." if en else
                    "نود پیدا نشد؛ یک نود فعال انتخاب کنید.",
                    status=404)
    gateway = get_gateway(conn, node["gateway_id"])
    if gateway is not None and gateway["owner_reseller_id"]:
        return fail( "This is a reseller-owned node; only that "
            "reseller's users can be created there." if en else
            "این نود مال نماینده است؛ فقط کاربران همان نماینده "
            "روی آن ساخته می‌شوند.", status=403)
    values, error = parse_node_user_form(req)
    if error:
        return fail(error)
    now = app.now()
    new_user_id = str(uuid.uuid4())
    try:
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,plan,"
            "registered_ip,traffic_cap_bytes,max_clients,expires_at,"
            "download_enabled,custom_policies,note,"
            "traffic_reset_cycle,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (new_user_id, node["id"], values["customer"],
             values["username"], values["plan"],
             values["registered_ip"], values["traffic_cap_bytes"],
             values["max_clients"], values["expires_at"],
             values["download_enabled"], values["custom_policies"],
             values["note"], values["traffic_reset_cycle"],
             now, now))
    except sqlite3.IntegrityError:
        conn.rollback()
        return fail( "This username already exists on the logical node."
            if en else
            "این نام کاربری روی این نود قبلاً هست.")
    bump_gateway_config(conn, node["gateway_id"], now)
    log_node_event(conn, node["gateway_id"], "user_assigned",
                   "tenant=%s username=%s plan=%s" % (
                       node["tenant_id"], values["username"],
                       values["plan"]),
                   req.ip, now, node_id=node["id"])
    conn.commit()
    return redirect(
        req, "/admin/users?msg=user_saved&created=%s" % new_user_id)


def handle_node_user_action(app, req, conn, user_id, action):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    user = get_node_user(conn, user_id)
    if user is None:
        return _nodes_error(req, "Assigned user not found." if en else
                           "کاربر اختصاص‌یافته پیدا نشد.", status=404)
    node = get_logical_node(conn, user["node_id"])
    gateway_id = node["gateway_id"] if node else ""
    now = app.now()
    if action == "edit":
        values, error = parse_node_user_form(
            req, existing_registered_ip=user["registered_ip"],
            existing_download_enabled=(
                1 if user_download_enabled(user) else 0),
            existing_custom_policies=(
                user["custom_policies"]
                if "custom_policies" in user.keys() else ""))
        if error:
            return _nodes_error(req, error)
        settle_reseller_billing(conn, user["reseller_id"], now)
        try:
            conn.execute(
                "UPDATE node_users SET customer=?,username=?,plan=?,"
                "registered_ip=?,traffic_cap_bytes=?,max_clients=?,"
                "expires_at=?,download_enabled=?,custom_policies=?,"
                "note=?,traffic_reset_cycle=?,updated_at=? "
                "WHERE id=?",
                (values["customer"], values["username"], values["plan"],
                 values["registered_ip"], values["traffic_cap_bytes"],
                 values["max_clients"], values["expires_at"],
                 values["download_enabled"],
                 values["custom_policies"], values["note"],
                 values["traffic_reset_cycle"], now, user_id))
        except sqlite3.IntegrityError:
            conn.rollback()
            return _nodes_error(
                req, "This username already exists on the logical node."
                if en else
                "این نام کاربری روی این نود قبلاً هست.")
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "user_edited",
                       "username=%s" % values["username"], req.ip, now,
                       node_id=user["node_id"])
        conn.commit()
        return redirect(req, "/admin/nodes?msg=user_saved")
    if action == "reset-usage":
        conn.execute(
            "UPDATE node_users SET usage_bytes=0,usage_reset_at=?,"
            "updated_at=? WHERE id=?", (now, now, user_id))
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "user_usage_reset",
                       "username=%s" % user["username"], req.ip, now,
                       node_id=user["node_id"])
        conn.commit()
        return redirect(req, "/admin/users?msg=usage_reset")
    if action == "regen-reg-password":
        regenerate_user_reg_password(app, conn, user)
        log_node_event(conn, gateway_id, "reg_password_regenerated",
                       "username=%s" % user["username"], req.ip, now,
                       node_id=user["node_id"])
        return redirect(req, "/admin/users?msg=user_saved&created=%s"
                        % user_id)
    if action == "extend":
        settle_reseller_billing(conn, user["reseller_id"], now)
        base = max(now, int(user["expires_at"] or now))
        conn.execute("UPDATE node_users SET expires_at=?,enabled=1,"
                     "updated_at=? WHERE id=?",
                     (base + 30 * 86400, now, user_id))
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "user_extended",
                       "username=%s" % user["username"], req.ip, now,
                       node_id=user["node_id"])
        conn.commit()
        return redirect(req, "/admin/users?msg=user_saved")
    if action in ("enable", "disable"):
        settle_reseller_billing(conn, user["reseller_id"], now)
        conn.execute("UPDATE node_users SET enabled=?,updated_at=? "
                     "WHERE id=?",
                     (1 if action == "enable" else 0, now, user_id))
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "user_" + action + "d",
                       "username=%s" % user["username"], req.ip, now,
                       node_id=user["node_id"])
        conn.commit()
        return redirect(req, "/admin/nodes?msg=user_%sd" % action)
    if action == "delete":
        end_reseller_user_billing(conn, user_id, now)
        conn.execute("DELETE FROM node_users WHERE id=?", (user_id,))
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "user_deleted",
                       "username=%s" % user["username"], req.ip, now,
                       node_id=user["node_id"])
        conn.commit()
        return redirect(req, "/admin/nodes?msg=user_deleted")
    return _nodes_error(req, "Invalid action." if en else "عملیات نامعتبر.",
                        status=404)


# --------------------------------------------------------------------------
# Resellers (نمایندگی) inside the one main RMD PANEL
#
# A reseller has its own account, caps (users / traffic / time),
# allowed logical nodes and plans, its own assigned users, stats,
# brand and sales-bot identity. Isolation is enforced on every
# reseller route: a reseller only ever sees and edits its own users,
# never admin settings or another reseller's data. The admin manages
# resellers from the «نماینده‌ها / Resellers» section.
# --------------------------------------------------------------------------

def get_reseller(conn, reseller_id):
    return conn.execute("SELECT * FROM resellers WHERE id=?",
                        (reseller_id,)).fetchone()


def reseller_node_mode(reseller):
    try:
        mode = reseller["node_mode"]
    except Exception:
        mode = "master"
    return mode if mode in ("master", "own") else "master"


def reseller_allowed_node_ids(conn, reseller_id):
    reseller = get_reseller(conn, reseller_id)
    if reseller is not None and reseller_node_mode(reseller) == "own":
        return [r["id"] for r in conn.execute(
            "SELECT n.id FROM nodes n JOIN gateways g "
            "ON g.id=n.gateway_id WHERE g.owner_reseller_id=? "
            "ORDER BY g.rowid,n.rowid", (reseller_id,)).fetchall()]
    return [r["node_id"] for r in conn.execute(
        "SELECT rn.node_id FROM reseller_nodes rn "
        "JOIN nodes n ON n.id=rn.node_id "
        "JOIN gateways g ON g.id=n.gateway_id "
        "WHERE rn.reseller_id=? AND g.owner_reseller_id=''",
        (reseller_id,)).fetchall()]


def master_node_rows(conn):
    return conn.execute(
        "SELECT n.*, g.name AS gateway_name FROM nodes n "
        "JOIN gateways g ON g.id=n.gateway_id "
        "WHERE g.owner_reseller_id='' ORDER BY g.rowid,n.rowid").fetchall()


def reseller_gateway_rows(conn, reseller_id):
    return conn.execute(
        "SELECT * FROM gateways WHERE owner_reseller_id=? "
        "ORDER BY rowid", (reseller_id,)).fetchall()


def reseller_allowed_plans(reseller):
    try:
        raw = reseller["allowed_plans"]
    except Exception:
        raw = None
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return list(PLANS)
    return normalize_allowed_plans(raw, allow_empty=True)


def reseller_active(reseller, now):
    return bool(reseller) and bool(reseller["enabled"]) and not (
        reseller["expires_at"] and int(reseller["expires_at"]) <= now)


def reseller_stats(conn, reseller_id):
    row = conn.execute(
        "SELECT COUNT(*) AS users, "
        "COALESCE(SUM(traffic_cap_bytes),0) AS allocated, "
        "COALESCE(SUM(usage_bytes),0) AS usage "
        "FROM node_users WHERE reseller_id=?", (reseller_id,)).fetchone()
    return {"users": row["users"], "allocated": row["allocated"],
            "usage": row["usage"]}


def _bump_all_gateway_configs(conn, now):
    conn.execute(
        "UPDATE gateways SET config_version=config_version+1,"
        "updated_at=?", (now,))


# --------------------------------------------------------------------------
# Reseller panel wallet (Pay as you go)
#
# Money is stored in micro-Toman so per-minute billing of an hourly
# price is exact in the ledger (70 Toman/hour = 1.1666.../minute).
# The fixed panel fee accrues even with zero users, but only while
# the reseller panel itself is enabled; each reseller user accrues
# only while active (enabled and not expired), matching the sales
# text ("only active users are counted"). A disabled panel accrues
# neither fee, and renewing/re-enabling a user (or re-enabling the
# panel) resumes accrual from that moment without back-billing the
# inactive period. Billing only runs
# while the panel has balance (or is in its free trial): once the
# balance is exhausted the panel is suspended, accrual pauses, and
# a later charge reactivates it without back-billing the suspended
# period. Legacy (pre-PAYG) resellers are exempt until converted.
# --------------------------------------------------------------------------

MICRO = 1000000


def payg_prices(conn):
    """PAYG prices from master settings (defaults = the example)."""
    def _int(key, default):
        try:
            return max(0, min(10 ** 12, int(get_setting(
                conn, key, str(default)) or default)))
        except (TypeError, ValueError):
            return default
    return {
        "display_dns_price": _int(
            "dns_sales_payg_display_dns_price", 50000),
        "fixed_hourly": _int("dns_sales_payg_fixed_hourly", 70),
        "user_hourly": _int("dns_sales_payg_user_hourly", 70),
        "min_charge": max(1, _int(
            "dns_sales_payg_min_charge", 10000)),
    }


def default_panel_node_mode(conn):
    """Node mode for a newly bought panel, set by the master admin.

    The buyer never chooses it. Safe default is "own": a fresh panel
    gets no master nodes until the admin assigns them (per reseller
    in the master panel, or by changing this default)."""
    mode = get_setting(conn, "dns_sales_panel_default_node_mode", "own")
    return mode if mode in ("master", "own") else "own"


def fmt_micro(micro):
    """Micro-Toman as a grouped Toman string (2 decimals if needed)."""
    micro = int(micro or 0)
    sign = "-" if micro < 0 else ""
    whole, frac = divmod(abs(micro), MICRO)
    text = "{:,}".format(whole)
    if frac:
        text += "." + ("%06d" % frac).rstrip("0")[:2].ljust(2, "0")
    return sign + text


def ensure_reseller_wallet(conn, reseller_id, mode="legacy",
                           now=None, trial_ends_at=None):
    now = int(now if now is not None else time.time())
    conn.execute(
        "INSERT OR IGNORE INTO reseller_wallets(reseller_id,"
        "billing_mode,balance_micro,trial_ends_at,last_billed_at,"
        "created_at,updated_at) VALUES(?,?,0,?,?,?,?)",
        (reseller_id, mode, trial_ends_at, now, now, now))
    return get_reseller_wallet(conn, reseller_id)


def get_reseller_wallet(conn, reseller_id):
    try:
        return conn.execute(
            "SELECT * FROM reseller_wallets WHERE reseller_id=?",
            (reseller_id,)).fetchone()
    except sqlite3.Error:
        return None


def _wallet_tx(conn, reseller_id, amount_micro, balance_after,
               kind, now, order_id="", period_start=None,
               period_end=None, detail=""):
    conn.execute(
        "INSERT INTO reseller_wallet_tx(id,reseller_id,"
        "amount_micro,balance_after_micro,kind,order_id,"
        "period_start,period_end,detail,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (str(uuid.uuid4()), reseller_id, int(amount_micro),
         int(balance_after), kind, order_id or "", period_start,
         period_end, (detail or "")[:200], int(now)))


def _set_wallet_suspended(conn, wallet, suspended, now):
    if bool(wallet["suspended"]) == bool(suspended):
        return False
    conn.execute(
        "UPDATE reseller_wallets SET suspended=?,updated_at=? "
        "WHERE reseller_id=?",
        (1 if suspended else 0, int(now), wallet["reseller_id"]))
    # Suspension/reactivation must reach nodes even though no user
    # row changed: bump every gateway config version.
    _bump_all_gateway_configs(conn, int(now))
    return True


def settle_reseller_billing(conn, reseller_id, now):
    """Bill up to ``now`` before a state change (user/reseller
    enable, disable, expiry edit or renewal) so the period before
    the change is charged under the old state and the inactive
    period after it is never back-billed. No-op for admin users."""
    if reseller_id:
        bill_reseller_wallet(conn, reseller_id, int(now))


def bill_reseller_wallet(conn, reseller_id, now=None):
    """Accrue fixed + per-user fees up to ``now``. Idempotent:
    last_billed_at advances in the same transaction as the ledger
    row, so a repeated call for the same instant charges nothing.
    Only active users (enabled, not expired) accrue the per-user
    fee, and a disabled reseller panel accrues neither fee; the
    inactive period is skipped, never back-billed after a renewal
    or re-enable. Caller commits. Returns the wallet row (or None)."""
    now = int(now if now is not None else time.time())
    wallet = ensure_reseller_wallet(conn, reseller_id, now=now)
    if wallet is None or wallet["billing_mode"] == "legacy":
        return wallet
    reseller = get_reseller(conn, reseller_id)
    if reseller is not None and not reseller["enabled"]:
        # Disabled panel: no fixed fee, no per-user fee. Advance
        # the billing clock so re-enabling resumes from then, not
        # from when the panel was switched off.
        if now > int(wallet["last_billed_at"] or 0):
            conn.execute(
                "UPDATE reseller_wallets SET last_billed_at=?,"
                "updated_at=? WHERE reseller_id=?",
                (now, now, reseller_id))
        if wallet["billing_mode"] == "payg" and \
                int(wallet["balance_micro"] or 0) <= 0:
            _set_wallet_suspended(conn, wallet, True, now)
        return get_reseller_wallet(conn, reseller_id)
    start = int(wallet["last_billed_at"] or now)
    trial_end = wallet["trial_ends_at"]
    if wallet["billing_mode"] == "trial":
        if trial_end and now < int(trial_end):
            return wallet
        # Trial over: billing starts at trial end, never before.
        start = max(start, int(trial_end or now))
        conn.execute(
            "UPDATE reseller_wallets SET billing_mode='payg',"
            "last_billed_at=?,updated_at=? WHERE reseller_id=?",
            (start, now, reseller_id))
        wallet = get_reseller_wallet(conn, reseller_id)
    if now <= start:
        if int(wallet["balance_micro"] or 0) <= 0:
            _set_wallet_suspended(conn, wallet, True, now)
            wallet = get_reseller_wallet(conn, reseller_id)
        return wallet
    if int(wallet["balance_micro"] or 0) <= 0:
        # Suspended: accrual pauses, no debt piles up.
        conn.execute(
            "UPDATE reseller_wallets SET last_billed_at=?,"
            "updated_at=? WHERE reseller_id=?",
            (now, now, reseller_id))
        _set_wallet_suspended(conn, wallet, True, now)
        return get_reseller_wallet(conn, reseller_id)
    prices = payg_prices(conn)
    rows = conn.execute(
        "SELECT b.started_at,b.ended_at,u.id AS user_row_id,"
        "u.enabled AS user_enabled,u.expires_at AS user_expires_at "
        "FROM reseller_user_billing b "
        "LEFT JOIN node_users u ON u.id=b.user_id "
        "WHERE b.reseller_id=? AND b.started_at<? AND "
        "(b.ended_at IS NULL OR b.ended_at>?)",
        (reseller_id, now, start)).fetchall()
    # Effective active interval per user: a disabled user accrues
    # nothing, an expired user stops at expires_at (renewing moves
    # expires_at forward and accrual resumes), and a deleted user
    # stops at ended_at. An orphaned open segment (user row gone,
    # never ended) accrues nothing instead of forever.
    segments = []
    for row in rows:
        seg_start = int(row["started_at"])
        seg_end = int(row["ended_at"]) \
            if row["ended_at"] is not None else None
        if row["user_row_id"] is None:
            if seg_end is None:
                continue
        else:
            if not row["user_enabled"]:
                continue
            if row["user_expires_at"]:
                expiry = int(row["user_expires_at"])
                seg_end = expiry if seg_end is None else \
                    min(seg_end, expiry)
        if seg_end is not None and seg_end <= seg_start:
            continue
        segments.append((seg_start, seg_end))
    # Split [start, now] at every user start/end inside it so each
    # active user is charged exactly for their active minutes.
    points = {start, now}
    for seg_start, seg_end in segments:
        for point in (seg_start, seg_end):
            if point and start < point < now:
                points.add(point)
    points = sorted(points)
    total_micro = 0
    user_seconds = 0
    for a, b in zip(points, points[1:]):
        if b <= a:
            continue
        users = sum(
            1 for seg_start, seg_end in segments
            if seg_start <= a and
            (seg_end is None or seg_end > a))
        user_seconds += users * (b - a)
        hourly = prices["fixed_hourly"] + \
            users * prices["user_hourly"]
        # Exact integer micro-Toman, rounded half-up per segment.
        total_micro += (hourly * MICRO * (b - a) + 1800) // 3600
    balance = int(wallet["balance_micro"] or 0)
    charge = min(balance, total_micro)
    new_balance = balance - charge
    conn.execute(
        "UPDATE reseller_wallets SET balance_micro=?,"
        "last_billed_at=?,updated_at=? WHERE reseller_id=?",
        (new_balance, now, now, reseller_id))
    if charge:
        _wallet_tx(
            conn, reseller_id, -charge, new_balance, "usage", now,
            period_start=start, period_end=now,
            detail="fixed+users user_seconds=%d" % user_seconds)
    wallet = get_reseller_wallet(conn, reseller_id)
    _set_wallet_suspended(conn, wallet, new_balance <= 0, now)
    return get_reseller_wallet(conn, reseller_id)


def bill_all_reseller_wallets(conn, now=None):
    now = int(now if now is not None else time.time())
    try:
        ids = [r[0] for r in conn.execute(
            "SELECT reseller_id FROM reseller_wallets "
            "WHERE billing_mode<>'legacy'").fetchall()]
    except sqlite3.Error:
        return 0
    for reseller_id in ids:
        bill_reseller_wallet(conn, reseller_id, now)
    return len(ids)


def credit_reseller_wallet(conn, reseller_id, amount_toman,
                           kind="charge", order_id="", now=None,
                           detail=""):
    """Credit a panel wallet. With an order_id the credit is
    idempotent (duplicate payment callbacks never double-charge).
    Caller commits. Returns (wallet, credited_bool)."""
    now = int(now if now is not None else time.time())
    amount = int(amount_toman or 0) * MICRO
    if amount <= 0:
        return get_reseller_wallet(conn, reseller_id), False
    wallet = ensure_reseller_wallet(conn, reseller_id, now=now)
    # Settle usage first so a charge after suspension is not eaten
    # by the suspended period, then credit.
    wallet = bill_reseller_wallet(conn, reseller_id, now)
    if order_id:
        seen = conn.execute(
            "SELECT 1 FROM reseller_wallet_tx WHERE order_id=? "
            "AND kind=?", (order_id, kind)).fetchone()
        if seen:
            return wallet, False
    balance = int(wallet["balance_micro"] or 0) + amount
    mode = wallet["billing_mode"]
    if mode == "legacy":
        mode = "payg"
    conn.execute(
        "UPDATE reseller_wallets SET balance_micro=?,"
        "billing_mode=?,last_billed_at=?,updated_at=? "
        "WHERE reseller_id=?",
        (balance, mode, now, now, reseller_id))
    try:
        _wallet_tx(conn, reseller_id, amount, balance, kind, now,
                   order_id=order_id, detail=detail)
    except sqlite3.IntegrityError:
        return get_reseller_wallet(conn, reseller_id), False
    wallet = get_reseller_wallet(conn, reseller_id)
    if not (mode == "trial" and wallet["trial_ends_at"] and
            now < int(wallet["trial_ends_at"])):
        _set_wallet_suspended(conn, wallet, False, now)
    return get_reseller_wallet(conn, reseller_id), True


def debit_reseller_wallet(conn, reseller_id, amount_toman,
                          kind="manual", order_id="", now=None,
                          detail=""):
    """Debit a panel wallet; never goes negative. Idempotent
    with an order_id. Caller commits. Returns (wallet, debited).
    Raises ValueError when the balance is insufficient."""
    now = int(now if now is not None else time.time())
    amount = int(amount_toman or 0) * MICRO
    if amount <= 0:
        return get_reseller_wallet(conn, reseller_id), False
    wallet = bill_reseller_wallet(conn, reseller_id, now)
    if order_id:
        seen = conn.execute(
            "SELECT 1 FROM reseller_wallet_tx WHERE order_id=? "
            "AND kind=?", (order_id, kind)).fetchone()
        if seen:
            return wallet, False
    balance = int(wallet["balance_micro"] or 0) - amount
    if balance < 0:
        raise ValueError("موجودی کیف پول پنل برای کسر کافی نیست.")
    conn.execute(
        "UPDATE reseller_wallets SET balance_micro=?,"
        "updated_at=? WHERE reseller_id=?",
        (balance, now, reseller_id))
    try:
        _wallet_tx(conn, reseller_id, -amount, balance, kind, now,
                   order_id=order_id, detail=detail)
    except sqlite3.IntegrityError:
        return get_reseller_wallet(conn, reseller_id), False
    wallet = get_reseller_wallet(conn, reseller_id)
    if balance == 0 and wallet["billing_mode"] == "payg":
        _set_wallet_suspended(conn, wallet, True, now)
    return get_reseller_wallet(conn, reseller_id), True


def reseller_wallet_state(conn, reseller, now=None, bill=True):
    """(wallet, service_active) for a reseller at ``now``."""
    now = int(now if now is not None else time.time())
    if not reseller:
        return None, False
    wallet = ensure_reseller_wallet(
        conn, reseller["id"], now=now)
    if bill:
        wallet = bill_reseller_wallet(conn, reseller["id"], now)
    if not reseller_active(reseller, now):
        # PAYG panels have no expiry; reseller_active only fails
        # here when disabled or a legacy expiry passed.
        if not reseller["enabled"]:
            return wallet, False
        if wallet["billing_mode"] != "legacy":
            pass
        else:
            return wallet, False
    if wallet["billing_mode"] == "legacy":
        return wallet, True
    if wallet["billing_mode"] == "trial" and \
            wallet["trial_ends_at"] and \
            now < int(wallet["trial_ends_at"]):
        return wallet, True
    return wallet, int(wallet["balance_micro"] or 0) > 0 and \
        not wallet["suspended"]


def track_reseller_user_billing(conn, user_id, reseller_id, now):
    if not reseller_id:
        return
    ensure_reseller_wallet(conn, reseller_id, now=now)
    conn.execute(
        "INSERT OR IGNORE INTO reseller_user_billing(user_id,"
        "reseller_id,started_at) VALUES(?,?,?)",
        (user_id, reseller_id, int(now)))


def end_reseller_user_billing(conn, user_id, now):
    row = conn.execute(
        "SELECT * FROM reseller_user_billing WHERE user_id=?",
        (user_id,)).fetchone()
    if row is None or row["ended_at"]:
        return
    conn.execute(
        "UPDATE reseller_user_billing SET ended_at=? "
        "WHERE user_id=?", (int(now), user_id))
    bill_reseller_wallet(conn, row["reseller_id"], int(now))


def _reseller_form_fields(lang, conn, values=None, creating=True):
    en = lang == "en"
    v = values or {}

    def val(name):
        return esc(v.get(name, ""))

    node_boxes = []
    selected_nodes = set(v.get("node_ids") or [])
    node_mode = v.get("node_mode") or "master"
    for node in master_node_rows(conn):
        node_boxes.append(
            '<label class="check"><input type="checkbox" name="node_ids" '
            'value="%s"%s><span>%s · %s (%s)</span></label>'
            % (esc(node["id"]),
               " checked" if node["id"] in selected_nodes else "",
               esc(node["gateway_name"]), esc(node["name"]),
               esc(node["tenant_id"])))
    return (
        '<div class="grid2">'
        '<div><label>%s *</label>'
        '<input type="text" name="username" dir="ltr" required '
        'maxlength="64" value="%s"></div>'
        '<div><label>%s%s</label>'
        '<input type="password" name="password" dir="ltr" '
        'autocomplete="new-password"></div>'
        '</div>'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="text" name="name" maxlength="80" value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="text" name="brand_name" maxlength="80" '
        'value="%s"></div>'
        '</div>'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="number" name="max_users" dir="ltr" min="0" '
        'step="1" value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="number" name="traffic_cap_gb" dir="ltr" min="0" '
        'step="any" value="%s"></div>'
        '</div>'
        '<label>%s</label>'
        '<input type="datetime-local" name="expires_at_input" value="%s">'
        '%s'
        '<label>%s</label>%s'
        '<div class="grid2">'
        '<div><label>%s</label>'
        '<input type="text" name="bot_username" dir="ltr" '
        'placeholder="@MySalesBot" value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="password" name="bot_token" dir="ltr" '
        'autocomplete="off" placeholder="%s"></div>'
        '</div>'
        % ("Username" if en else "نام کاربری", val("username"),
           "Password" if en else "رمز عبور",
           " *" if creating else
           (" (empty = unchanged)" if en else " (خالی = بدون تغییر)"),
           "Name" if en else "نام", val("name"),
           "Brand name" if en else "نام برند", val("brand_name"),
           "Max users (0 = unlimited)" if en else
           "سقف کاربر (۰ = نامحدود)", val("max_users"),
           "Traffic cap GB (0 = unlimited)" if en else
           "سقف حجم گیگابایت (۰ = نامحدود)", val("traffic_cap_gb"),
           "Reseller expiry (Tehran, empty = none)" if en else
           "انقضای نمایندگی (تهران، خالی = بدون انقضا)",
           val("expires_at_input"),
           allowed_plans_checkboxes(v.get("allowed_plans") if "allowed_plans" in v else PLANS,
                                    lang),
           ("<div class=\"card\" style=\"margin:14px 0;padding:14px\">"
            "<h3>%s</h3>"
            "<label class=\"check\"><input type=\"radio\" "
            "name=\"node_mode\" value=\"master\"%s><span><b>%s</b>"
            "<span class=\"sub\" style=\"display:block\">%s</span>"
            "</span></label>"
            "<label class=\"check\"><input type=\"radio\" "
            "name=\"node_mode\" value=\"own\"%s><span><b>%s</b>"
            "<span class=\"sub\" style=\"display:block\">%s</span>"
            "</span></label>"
            "<p class=\"muted small\">%s</p></div>"
            % ("Node source" if en else "منبع نود نماینده",
               " checked" if node_mode != "own" else "",
               "Master panel nodes" if en else "نود پنل مستر",
               "Uses only the master nodes selected below." if en else
               "فقط از نودهای مستر انتخاب‌شده در پایین استفاده می‌شود.",
               " checked" if node_mode == "own" else "",
               "Reseller's own node" if en else "نود خود نماینده",
               "The reseller connects their own server from their panel; "
               "new users and bot sales use only that node." if en else
               "نماینده سرور خودش را از پنل خودش وصل می‌کند؛ کاربران "
               "جدید و فروش ربات فقط روی همان نود هستند.",
               "Changing mode never moves or deletes existing users. "
               "They stay on their current node until expiry; new "
               "users use the newly selected source." if en else
               "⚠ تغییر حالت، کاربران موجود را جابه‌جا یا حذف نمی‌کند؛ "
               "تا انقضا روی نود فعلی می‌مانند و فقط کاربران جدید از "
               "منبع تازه استفاده می‌کنند."))
           + ("Allowed master nodes (master mode only)" if en else
              "نودهای مجاز پنل مستر (فقط در حالت مستر)"),
           "".join(node_boxes) or
           '<p class="muted small">%s</p>' % (
               "No logical node yet." if en else
               "هنوز نود نیست."),
           "Sales bot username" if en else "آیدی ربات فروش",
           val("bot_username"),
           "Sales bot token" if en else "توکن ربات فروش",
           "stored encrypted, never shown" if en else
           "رمزنگاری‌شده ذخیره می‌شود و نمایش داده نمی‌شود")
        + '<p class="muted small">%s</p>' % (
            "The reseller manages their sales bot (token, card, "
            "plans, orders) from their own panel → Sales bot; "
            "the token is stored encrypted only." if en else
            "نماینده ربات فروشش (توکن، کارت، پلن‌ها و سفارش‌ها) "
            "را از پنل خودش ← «ربات فروش» مدیریت می‌کند؛ توکن "
            "فقط رمزگذاری‌شده ذخیره می‌شود.")
        + '<label class="check"><input type="checkbox" '
        'name="sub_locked" value="1"%s><span>%s</span></label>'
        % (" checked" if v.get("sub_locked") else "",
           "Lock subscription theme & domain" if en else
           "قفل تم و دامنهٔ اشتراک"))


def parse_reseller_form(app, req, conn, existing=None):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    form = req.form
    username = (form.get("username") or "").strip().lower()
    if not re.match(r"^[a-z0-9][a-z0-9_.-]{0,63}$", username):
        return None, ("Username must be lowercase letters/digits and "
                      ". _ - (max 64)." if en else
                      "نام کاربری باید حروف کوچک/عدد و . _ - باشد.")
    password = form.get("password") or ""
    if existing is None and len(password) < 8:
        return None, ("Password must be at least 8 characters." if en
                      else "رمز عبور باید حداقل ۸ نویسه باشد.")
    if password and len(password) < 8:
        return None, ("Password must be at least 8 characters." if en
                      else "رمز عبور باید حداقل ۸ نویسه باشد.")
    try:
        max_users = int(form.get("max_users") or 0)
        cap_gb = float(form.get("traffic_cap_gb") or 0)
    except (TypeError, ValueError):
        return None, ("Caps must be numbers." if en else
                      "سقف‌ها باید عدد باشند.")
    if max_users < 0 or max_users > 1000000 or cap_gb < 0 \
            or cap_gb > 10 ** 6:
        return None, ("Caps are out of range." if en else
                      "سقف‌ها خارج از محدوده‌اند.")
    try:
        expires_at = parse_expiry_input(form.get("expires_at_input"))
    except ValueError:
        return None, ("Expiry date is not valid." if en else
                      "تاریخ انقضا معتبر نیست.")
    allowed = normalize_allowed_plans(
        req.form_multi.get("allowed_plans") or [], allow_empty=True)
    node_mode = (form.get("node_mode") or
                 (reseller_node_mode(existing) if existing else
                  "master")).strip()
    if node_mode not in ("master", "own"):
        return None, ("Node source is not valid." if en else
                      "منبع نود معتبر نیست.")
    master_ids = {n["id"] for n in master_node_rows(conn)}
    node_ids = [n for n in (req.form_multi.get("node_ids") or [])
                if n in master_ids]
    bot_username = (form.get("bot_username") or "").strip()
    if bot_username and not re.match(r"^@?[A-Za-z0-9_]{3,64}$",
                                     bot_username):
        return None, ("Bot username is not valid." if en else
                      "آیدی ربات معتبر نیست.")
    if bot_username and not bot_username.startswith("@"):
        bot_username = "@" + bot_username
    return {
        "username": username, "password": password,
        "name": (form.get("name") or "").strip()[:80],
        "brand_name": (form.get("brand_name") or "").strip()[:80],
        "max_users": max_users,
        "traffic_cap_bytes": int(cap_gb * 1024 ** 3),
        "expires_at": expires_at, "allowed_plans": allowed,
        "node_ids": node_ids, "node_mode": node_mode,
        "bot_username": bot_username,
        "sub_locked": 1 if form.get("sub_locked") else 0,
        "bot_token": (form.get("bot_token") or "").strip(),
    }, None


def _sync_reseller_bot(app, conn, reseller_id, previous_token=""):
    try:
        import dns_sales
        fresh = get_reseller(conn, reseller_id)
        if fresh is not None:
            dns_sales.sync_reseller_webhook(
                app, conn, fresh, previous_token=previous_token)
    except Exception:
        pass


def _save_reseller(app, conn, values, existing=None):
    now = app.now()
    if existing is None:
        reseller_id = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO resellers(id,username,password_hash,name,"
            "brand_name,max_users,traffic_cap_bytes,expires_at,"
            "allowed_plans,node_mode,bot_token_enc,bot_username,sub_locked,"
            "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (reseller_id, values["username"],
             hash_password(values["password"]), values["name"],
             values["brand_name"], values["max_users"],
             values["traffic_cap_bytes"], values["expires_at"],
             json.dumps(values["allowed_plans"]), values["node_mode"],
             encrypt_secret(app, values["bot_token"])
             if values["bot_token"] else "",
             values["bot_username"], values.get("sub_locked", 0),
             now, now))
    else:
        reseller_id = existing["id"]
        password_hash = hash_password(values["password"]) \
            if values["password"] else existing["password_hash"]
        bot_token_enc = encrypt_secret(app, values["bot_token"]) \
            if values["bot_token"] else existing["bot_token_enc"]
        conn.execute(
            "UPDATE resellers SET username=?,password_hash=?,name=?,"
            "brand_name=?,max_users=?,traffic_cap_bytes=?,expires_at=?,"
            "allowed_plans=?,node_mode=?,bot_token_enc=?,bot_username=?,"
            "sub_locked=?,updated_at=? WHERE id=?",
            (values["username"], password_hash, values["name"],
             values["brand_name"], values["max_users"],
             values["traffic_cap_bytes"], values["expires_at"],
             json.dumps(values["allowed_plans"]), values["node_mode"],
             bot_token_enc,
             values["bot_username"], values.get("sub_locked", 0),
             now, reseller_id))
    conn.execute("DELETE FROM reseller_nodes WHERE reseller_id=?",
                 (reseller_id,))
    for node_id in values["node_ids"]:
        conn.execute(
            "INSERT OR IGNORE INTO reseller_nodes(reseller_id,node_id) "
            "VALUES(?,?)", (reseller_id, node_id))
    _bump_all_gateway_configs(conn, now)
    if values.get("bot_token"):
        prev = ""
        if existing is not None and existing["bot_token_enc"]:
            prev = decrypt_secret(app, existing["bot_token_enc"]) or ""
        _sync_reseller_bot(app, conn, reseller_id,
                           prev if prev != values["bot_token"] else "")
    return reseller_id


def handle_resellers(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    now = app.now()
    csrf = req.csrf_token()
    resellers = conn.execute(
        "SELECT * FROM resellers ORDER BY rowid").fetchall()
    rows = []
    modals = []
    for reseller in resellers:
        rid = esc(reseller["id"])
        stats = reseller_stats(conn, reseller["id"])
        allowed_nodes = reseller_allowed_node_ids(conn, reseller["id"])
        active = reseller_active(reseller, now)
        status = ('<span class="badge b-active">%s</span>'
                  % ("Active" if en else "فعال")) if active else \
            ('<span class="badge b-disabled">%s</span>'
             % ("Disabled/expired" if en else "غیرفعال/منقضی"))
        menu = [
            '<button class="menu-item" type="button" '
            'data-open="edit-reseller-%s">%s</button>'
            % (rid, "Edit" if en else "ویرایش"),
        ]
        if reseller["enabled"]:
            menu.append(menu_action(
                csrf, "/admin/resellers/%s/disable" % rid,
                "Temporarily disable panel" if en else "⛔ غیرفعال‌کردن موقت پنل",
                confirm=("Temporarily disable this panel? Its users "
                         "leave the node until re-enabled; nothing "
                         "is deleted." if en else
                         "این پنل موقت غیرفعال شود؟ کاربرانش تا "
                         "فعال‌سازی دوباره از نود حذف می‌شوند و "
                         "هیچ داده‌ای پاک نمی‌شود."),
                confirm_ok="Disable" if en else "غیرفعال‌کردن موقت"))
        else:
            menu.append(menu_action(
                csrf, "/admin/resellers/%s/enable" % rid,
                "Re-enable panel" if en else "✅ فعال‌کردن دوباره پنل"))
        menu.append(menu_link(
            "/admin/resellers/%s/settings" % rid,
            "Sections & settings" if en else "بخش‌ها و تنظیمات"))
        menu.append(menu_link(
            "/admin/resellers/%s/preview" % rid,
            "Preview subscription" if en else "پیش‌نمایش اشتراک"))
        menu.append(menu_action(
            csrf, "/admin/resellers/%s/reset-theme" % rid,
            "Reset theme & domain" if en else "بازنشانی تم و دامنه",
            confirm=("Reset this reseller's subscription theme and "
                     "domain?" if en else
                     "تم و دامنهٔ اشتراک این نماینده بازنشانی شود؟"),
            confirm_ok="Reset" if en else "بازنشانی"))
        menu.append("")
        menu.append(menu_action(
            csrf, "/admin/resellers/%s/delete" % rid,
            "Delete" if en else "حذف", danger=True,
            confirm=("Delete this reseller? Its users move to the "
                     "admin." if en else
                     "این نماینده حذف شود؟ کاربرانش به مدیر منتقل "
                     "می‌شوند."),
            confirm_ok="Delete" if en else "حذف"))
        cap_users = "%d / %s" % (
            stats["users"], reseller["max_users"] or
            ("unlimited" if en else "نامحدود"))
        cap_traffic = "%s / %s" % (
            human_bytes(stats["allocated"]),
            human_bytes(reseller["traffic_cap_bytes"])
            if reseller["traffic_cap_bytes"] else
            ("unlimited" if en else "نامحدود"))
        rows.append(
            '<tr>'
            '<td data-label="%s"><b>%s</b>'
            '<span class="sub mono">%s</span>'
            '<span class="sub">%s</span></td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s">%s<span class="sub">%s</span></td>'
            '<td data-label="%s">%s<span class="sub">%s: %s</span></td>'
            '<td data-label="%s">%s<span class="sub">%s</span></td>'
            '<td data-label="%s">%s</td>'
            '<td class="actions-cell">%s</td></tr>'
            % ("Reseller" if en else "نماینده",
               esc(reseller["brand_name"] or reseller["name"]
                   or reseller["username"]),
               esc(reseller["username"]), esc(reseller["name"] or "—"),
               "Status" if en else "وضعیت", status,
               "Caps (users · traffic)" if en else "سقف (کاربر · حجم)",
               esc(cap_users), esc(cap_traffic),
               "Usage" if en else "مصرف",
               esc(human_bytes(stats["usage"])),
               "expiry" if en else "انقضا",
               esc(fmt_ts(reseller["expires_at"]))
               if reseller["expires_at"] else "—",
               "Node source" if en else "منبع نود",
               (("Own node · %d" % len(allowed_nodes)) if
                reseller_node_mode(reseller) == "own" else
                ("Master · %d" % len(allowed_nodes))) if en else
               (("نود خودش · %d" % len(allowed_nodes)) if
                reseller_node_mode(reseller) == "own" else
                ("مستر · %d" % len(allowed_nodes))),
               esc(plan_labels(reseller_allowed_plans(reseller), lang)),
               "Sales bot" if en else "ربات فروش",
               esc((reseller["bot_username"] or "—") + " · " +
                   (reseller["sub_domain"] or "—") + " (" +
                   reseller["sub_domain_status"] + ")"),
               dots_menu(menu)))
        cap_gb = (reseller["traffic_cap_bytes"] or 0) / float(1024 ** 3)
        expires_value = ""
        if reseller["expires_at"]:
            expires_value = datetime.fromtimestamp(
                int(reseller["expires_at"]), TEHRAN).strftime(
                "%Y-%m-%dT%H:%M")
        modals.append(modal(
            "edit-reseller-%s" % rid,
            "Edit reseller" if en else "ویرایش نماینده",
            '<form method="post" action="/admin/resellers/%s/edit">%s%s'
            '<div class="form-foot">'
            '<button class="btn ghost" type="button" data-close>%s'
            '</button><button class="btn" type="submit">%s</button>'
            '</div></form>'
            % (rid, csrf_field(csrf),
               _reseller_form_fields(lang, conn, {
                   "username": reseller["username"],
                   "name": reseller["name"],
                   "brand_name": reseller["brand_name"],
                   "max_users": reseller["max_users"],
                   "traffic_cap_gb": ("%g" % cap_gb) if cap_gb else "0",
                   "expires_at_input": expires_value,
                   "allowed_plans": reseller_allowed_plans(reseller),
                   "node_ids": allowed_nodes,
                   "node_mode": reseller_node_mode(reseller),
                   "bot_username": reseller["bot_username"],
                   "sub_locked": reseller["sub_locked"],
               }, creating=False),
               "Cancel" if en else "لغو", "Save" if en else "ذخیره"),
            lang=lang))
    add_modal = modal(
        "add-reseller-modal",
        "Add reseller" if en else "افزودن نماینده",
        '<form method="post" action="/admin/resellers/new">%s%s'
        '<div class="form-foot">'
        '<button class="btn ghost" type="button" data-close>%s</button>'
        '<button class="btn" type="submit">%s</button></div></form>'
        % (csrf_field(csrf), _reseller_form_fields(lang, conn),
           "Cancel" if en else "لغو",
           "Add reseller" if en else "افزودن نماینده"),
        lang=lang)
    msg = req.query.get("msg", "")
    body = (
        (alert_html("ok", msg_text(req, msg)) if msg in MSG_FA else "")
        + '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div>'
        '<button class="btn" type="button" '
        'data-open="add-reseller-modal">+ %s</button></div>'
        % (t(lang, "resellers"),
           ("Resellers sign in at %s with their own account; they "
            "only see their own users, allowed nodes and plans, "
            "within their caps." % reseller_login_url(app, conn)
            if en else
            "نماینده‌ها با حساب خودشان از %s وارد می‌شوند و فقط "
            "کاربران خودشان، نودها و پلن‌های مجاز را در سقف "
            "خودشان می‌بینند." % reseller_login_url(app, conn)),
           "Add reseller" if en else "افزودن نماینده")
        + '<p><a class="btn ghost small" href="/admin/themes">%s</a></p>'
        % ("Subscription themes / template import" if en else
           "تم‌های اشتراک / وارد کردن تم صفحه اشتراک")
        + '<div class="card">%s</div>'
        % (('<div class="table-wrap">'
            '<table class="responsive node-table"><thead><tr>'
            '<th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th>'
            '<th>%s</th><th></th></tr></thead><tbody>%s</tbody>'
            '</table></div>'
            % ("Reseller" if en else "نماینده",
               "Status" if en else "وضعیت",
               "Caps" if en else "سقف",
               "Usage" if en else "مصرف",
               "Node source" if en else "منبع نود",
               "Sales bot" if en else "ربات فروش",
               "".join(rows)))
           if rows else
           '<div class="empty">%s</div>' % (
               "No reseller yet." if en else "هنوز نماینده‌ای نیست."))
        + add_modal + "".join(modals))
    return respond(req, 200, page(req, t(lang, "resellers"), body,
                                  authed=True, csrf=csrf))


def _resellers_error(req, message, status=400):
    lang = getattr(req, "lang", "en")
    body = (alert_html("err", message)
            + '<p><a href="/admin/resellers">%s</a></p>'
            % ("Back to resellers" if lang == "en" else
               "بازگشت به نماینده‌ها"))
    return respond(req, status, page(
        req, t(lang, "resellers"), body, authed=True,
        csrf=req.csrf_token()))


def handle_admin_reseller_detail(app, req, conn, reseller):
    """Admin view of one reseller, in the same clean sections the
    reseller sees, with lock / reset / domain-check controls."""
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    csrf = req.csrf_token()
    rid = esc(reseller["id"])
    stats = reseller_stats(conn, reseller["id"])
    offers = conn.execute(
        "SELECT * FROM sales_offers WHERE owner=? "
        "ORDER BY sort,created_at", (reseller["id"],)).fetchall()
    orders = conn.execute(
        "SELECT COUNT(*) AS c, "
        "SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS p, "
        "SUM(CASE WHEN status='approved' THEN price ELSE 0 END) "
        "AS revenue FROM sales_orders WHERE owner=?",
        (reseller["id"],)).fetchone()

    def card(title, note, inner):
        return ('<div class="card"><h2>%s</h2>'
                '<p class="muted small">%s</p>%s</div>'
                % (esc(title), esc(note), inner))

    def dl(rows):
        return "<dl>%s</dl>" % "".join(
            "<dt>%s</dt><dd>%s</dd>" % (esc(k), v) for k, v in rows)

    def action(action_name, label, danger=False, confirm=""):
        return ('<form method="post" style="display:inline" '
                'action="/admin/resellers/%s/%s">%s'
                '<button class="btn %ssmall" type="submit"%s>%s'
                '</button></form> '
                % (rid, action_name, csrf_field(csrf),
                   "danger " if danger else "ghost ",
                   confirm_attrs(confirm, label, label,
                                 danger=danger) if confirm else "",
                   esc(label)))

    lock_label = ("Unlock theme & domain" if en else
                  "بازکردن قفل تم و دامنه") if reseller["sub_locked"] \
        else ("Lock theme & domain" if en else "قفل تم و دامنه")
    profile = card(
        "Profile & brand" if en else "پروفایل و برند",
        "Identity this reseller's users see." if en else
        "هویتی که کاربران این نماینده می‌بینند.",
        dl([("Username" if en else "نام کاربری",
             '<span class="mono">%s</span>' % esc(reseller["username"])),
            ("Brand" if en else "برند",
             esc(reseller["brand_name"] or "—")),
            ("Slogan" if en else "شعار",
             esc(reseller["sub_slogan"] or "—")),
            ("Status" if en else "وضعیت",
             esc(("Active" if en else "فعال")
                 if reseller_active(reseller, app.now()) else
                 ("Disabled/expired" if en else "غیرفعال/منقضی"))),
            ("Expiry" if en else "انقضا",
             esc(fmt_ts(reseller["expires_at"])
                 if reseller["expires_at"] else
                 ("unlimited" if en else "نامحدود")))]))
    theme = card(
        "Subscription theme" if en else "تم صفحه اشتراک",
        "Lock stops the reseller changing theme/domain; reset "
        "returns both to the panel default." if en else
        "قفل جلوی تغییر تم و دامنه توسط نماینده را می‌گیرد؛ "
        "بازنشانی هر دو را به پیش‌فرض پنل برمی‌گرداند.",
        dl([("Active theme" if en else "تم فعال",
             esc(reseller["active_theme_id"] or
                 ("panel default" if en else "پیش‌فرض پنل"))),
            ("Mode" if en else "حالت", esc(reseller["sub_theme_mode"])),
            ("Locked" if en else "قفل",
             esc(("yes" if en else "بله") if reseller["sub_locked"]
                 else ("no" if en else "خیر")))])
        + '<p><a class="btn ghost small" '
          'href="/admin/resellers/%s/preview">%s</a> %s%s</p>'
        % (rid, "Preview subscription" if en else "پیش‌نمایش اشتراک",
           action("unlock" if reseller["sub_locked"] else "lock",
                  lock_label),
           action("reset-theme",
                  "Reset theme & domain" if en else
                  "بازنشانی تم و دامنه",
                  confirm="Reset this reseller's subscription theme "
                  "and domain?" if en else
                  "تم و دامنهٔ اشتراک این نماینده بازنشانی شود؟")))
    domain = card(
        "Subscription domain" if en else "دامنه اشتراک",
        "Same connection guide and status the reseller sees."
        if en else "همان راهنمای اتصال و وضعیتی که نماینده می‌بیند.",
        ('<p><span class="mono" dir="ltr">%s</span></p>'
         % esc(reseller["sub_domain"] or "—"))
        + domain_guide_html(
            app, conn, reseller, lang, csrf,
            "/admin/resellers/%s/check-domain" % rid))
    bot = card(
        "Sales bot" if en else "ربات فروش",
        "The reseller's own bot; token is never shown." if en else
        "ربات خود نماینده؛ توکن نمایش داده نمی‌شود.",
        dl([("Bot" if en else "ربات",
             esc(reseller["bot_username"] or "—")),
            ("Enabled" if en else "فعال",
             esc(("yes" if en else "بله") if reseller["bot_enabled"]
                 else ("no" if en else "خیر"))),
            ("Connection" if en else "اتصال",
             esc((reseller["bot_webhook_status"] or "—") +
                 ((" · " + reseller["bot_webhook_error"])
                  if reseller["bot_webhook_error"] else ""))),
            ("Card" if en else "کارت",
             esc(reseller["bot_card_number"] or "—"))]))
    prices = card(
        "Prices & plans" if en else "قیمت‌ها و پلن‌ها",
        "Plans this reseller's bot sells." if en else
        "پلن‌هایی که ربات این نماینده می‌فروشد.",
        ('<div class="table-wrap"><table class="responsive">'
         '<tbody>%s</tbody></table></div>' % "".join(
             '<tr><td data-label="%s">%s</td>'
             '<td data-label="%s">%s</td></tr>'
             % ("Plan" if en else "پلن",
                esc(o["title_en"] if en else o["title_fa"]
                    or plan_label(o["plan"], lang)),
                "Price" if en else "قیمت",
                esc("{:,}".format(o["price"]))) for o in offers))
        if offers else
        '<div class="empty">%s</div>' % (
            "No plan yet." if en else "هنوز پلنی ندارد."))
    texts = card(
        "Bot texts" if en else "متن‌های ربات",
        "Welcome, rules and FAQ shown to this reseller's buyers."
        if en else "خوش‌آمد، قوانین و سؤالات متداول خریداران این نماینده.",
        dl([("Support" if en else "پشتیبانی",
             esc(reseller["bot_support"] or "—")),
            ("Welcome" if en else "خوش‌آمد",
             esc((reseller["bot_welcome"] or "—")[:200])),
            ("Rules" if en else "قوانین",
             esc((reseller["bot_rules"] or "—")[:200])),
            ("FAQ" if en else "سؤالات متداول",
             esc((reseller["bot_faq"] or "—")[:200]))]))
    security = card(
        "Security" if en else "امنیت و رمز",
        "Sign-in is only on the reseller domain." if en else
        "ورود فقط از دامنهٔ نماینده‌هاست.",
        dl([("Sign-in address" if en else "آدرس ورود",
             '<span class="mono" dir="ltr">%s</span>'
             % esc(reseller_login_url(app, conn))),
            ("Node source" if en else "منبع نود",
             esc("own node" if reseller_node_mode(reseller) == "own"
                 else "master nodes") if en else
             esc("نود خودش" if reseller_node_mode(reseller) == "own"
                 else "نود پنل مستر")),
            ("Allowed plans" if en else "پلن‌های مجاز",
             esc(plan_labels(
                 reseller_allowed_plans(reseller), lang)))])
        + "<p>%s</p>" % action(
            "revoke-sessions",
            "Revoke reseller sessions" if en else
            "ابطال نشست‌های نماینده",
            confirm="Sign this reseller out everywhere?" if en else
            "نماینده از همه‌جا خارج شود؟"))
    stats_card = card(
        "Usage & stats" if en else "آمار و مصرف",
        "Users, traffic and sales for this reseller." if en else
        "کاربران، مصرف و فروش این نماینده.",
        dl([("Users" if en else "کاربران",
             esc("%d / %s" % (stats["users"],
                              reseller["max_users"] or
                              ("unlimited" if en else "نامحدود")))),
            ("Traffic used" if en else "مصرف",
             esc(human_bytes(stats["usage"]))),
            ("Pending orders" if en else "سفارش در انتظار",
             esc(orders["p"] or 0)),
            ("Revenue (Toman)" if en else "درآمد (تومان)",
             esc("{:,}".format(orders["revenue"] or 0)))]))
    wallet, wallet_active = reseller_wallet_state(
        conn, reseller, app.now())
    conn.commit()
    wallet_card = card(
        "Panel wallet (Pay as you go)" if en else
        "کیف پول پنل (Pay as you go)",
        "Legacy panels are exempt until converted or charged."
        if en else
        "پنل‌های قدیمی تا تبدیل یا شارژ، از کسر هزینه معاف‌اند.",
        dl([("Mode" if en else "مدل", esc(wallet["billing_mode"])),
            ("Balance (Toman)" if en else "موجودی (تومان)",
             esc(fmt_micro(wallet["balance_micro"]))),
            ("Service" if en else "سرویس",
             esc("active" if wallet_active else "suspended")
             if en else esc("فعال" if wallet_active
                            else "متوقف"))])
        + '<form method="post" action="/admin/resellers/%s/'
          'wallet-charge">%s<div class="grid2">'
          '<div><label>%s</label><input type="number" '
          'name="amount" dir="ltr" min="1"></div></div>'
          '<div class="form-foot"><button class="btn" '
          'type="submit">%s</button></div></form>'
          % (rid, csrf_field(csrf),
             "Manual charge (Toman)" if en else
             "شارژ دستی (تومان)",
             "Charge panel wallet" if en else
             "شارژ کیف پول پنل"))
    msg = req.query.get("msg", "")
    body = (
        (alert_html("ok", msg_text(req, msg)) if msg in MSG_FA else "")
        + '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub"><span class="mono">%s</span></div></div>'
        '<a class="btn ghost" href="/admin/resellers">%s</a></div>'
        % (esc(reseller["brand_name"] or reseller["username"]),
           esc(reseller["username"]),
           "Back to resellers" if en else "بازگشت به نماینده‌ها")
        + profile + wallet_card + theme + domain + bot + prices
        + texts + security + stats_card)
    return respond(req, 200, page(
        req, "Reseller" if en else "نماینده", body, authed=True,
        csrf=csrf))



def handle_reseller_create(app, req, conn):
    values, error = parse_reseller_form(app, req, conn)
    if error:
        return _resellers_error(req, error)
    try:
        _save_reseller(app, conn, values)
    except sqlite3.IntegrityError:
        conn.rollback()
        return _resellers_error(
            req, "This username is already taken."
            if getattr(req, "lang", "en") == "en" else
            "این نام کاربری قبلاً گرفته شده است.")
    conn.commit()
    return redirect(req, "/admin/resellers?msg=reseller_saved")


def handle_reseller_action(app, req, conn, reseller_id, action):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    reseller = get_reseller(conn, reseller_id)
    if reseller is None:
        return _resellers_error(req, "Reseller not found." if en else
                               "نماینده پیدا نشد.", status=404)
    now = app.now()
    if action == "edit":
        values, error = parse_reseller_form(app, req, conn,
                                            existing=reseller)
        if error:
            return _resellers_error(req, error)
        try:
            _save_reseller(app, conn, values, existing=reseller)
        except sqlite3.IntegrityError:
            conn.rollback()
            return _resellers_error(
                req, "This username is already taken." if en else
                "این نام کاربری قبلاً گرفته شده است.")
        conn.commit()
        return redirect(req, "/admin/resellers?msg=reseller_saved")
    if action in ("enable", "disable"):
        settle_reseller_billing(conn, reseller_id, now)
        conn.execute("UPDATE resellers SET enabled=?,updated_at=? "
                     "WHERE id=?",
                     (1 if action == "enable" else 0, now, reseller_id))
        _bump_all_gateway_configs(conn, now)
        _sync_reseller_bot(app, conn, reseller_id)
        conn.commit()
        return redirect(req, "/admin/resellers?msg=reseller_%sd"
                        % action)
    if action in ("lock", "unlock"):
        conn.execute(
            "UPDATE resellers SET sub_locked=?,updated_at=? "
            "WHERE id=?",
            (1 if action == "lock" else 0, now, reseller_id))
        conn.commit()
        return redirect(
            req, "/admin/resellers/%s/settings?msg=reseller_saved"
            % reseller_id)
    if action == "check-domain":
        if reseller["sub_domain"]:
            run_domain_check(app, conn, reseller)
            conn.commit()
        return redirect(
            req, "/admin/resellers/%s/settings?msg=reseller_saved"
            % reseller_id)
    if action == "revoke-sessions":
        conn.execute("DELETE FROM reseller_sessions "
                     "WHERE reseller_id=?", (reseller_id,))
        conn.commit()
        return redirect(
            req, "/admin/resellers/%s/settings?msg=reseller_saved"
            % reseller_id)
    if action == "wallet-charge":
        amount = int(re.sub(r"\D", "",
                            req.form.get("amount") or "") or 0)
        if amount <= 0:
            return _resellers_error(
                req, "مبلغ شارژ معتبر نیست.")
        credit_reseller_wallet(
            conn, reseller_id, amount, kind="manual", now=now)
        conn.commit()
        return redirect(
            req, "/admin/resellers/%s/settings?msg=reseller_saved"
            % reseller_id)
    if action == "settings":
        return handle_admin_reseller_detail(app, req, conn, reseller)
    if action == "preview":
        return subscription_page(req, conn,
                                 _sample_user(conn, reseller),
                                 reseller, sample=True)
    if action == "reset-theme":
        conn.execute(
            "UPDATE resellers SET sub_slogan='',sub_logo_data='',"
            "sub_theme_mode='dark',sub_bg_color='',sub_domain=NULL,"
            "sub_domain_status='none',sub_domain_token='',"
            "sub_domain_checked_at=NULL,sub_tls_status='manual',"
            "active_theme_id='',sub_locked=0,updated_at=? WHERE id=?",
            (now, reseller_id))
        conn.commit()
        return redirect(req, "/admin/resellers?msg=reseller_saved")
    if action == "delete":
        _sync_reseller_bot(app, conn, reseller_id)
        conn.execute(
            "UPDATE gateways SET enabled=0,credential_hash='',"
            "provisional_credential_hash='',"
            "provisional_credential_enc='',pending_credential_enc='',"
            "prev_credential_hash='',updated_at=? "
            "WHERE owner_reseller_id=?", (now, reseller_id))
        conn.execute(
            "UPDATE gateway_join_codes SET revoked_at=? WHERE "
            "gateway_id IN (SELECT id FROM gateways WHERE "
            "owner_reseller_id=?) AND used_at IS NULL AND "
            "revoked_at IS NULL", (now, reseller_id))
        conn.execute("UPDATE node_users SET reseller_id='' "
                     "WHERE reseller_id=?", (reseller_id,))
        # Pending orders move to main below; their discount
        # reservations must move with them, or a later reject
        # would release (decrement) a same-named main code.
        for _disc in conn.execute(
                "SELECT discount_code AS code,COUNT(*) AS c "
                "FROM sales_orders "
                "WHERE owner=? AND status='pending' "
                "AND discount_reserved=1 AND discount_code<>'' "
                "GROUP BY discount_code",
                (reseller_id,)).fetchall():
            _main_disc = conn.execute(
                "SELECT id FROM sales_discounts WHERE owner='main' "
                "AND code=?", (_disc["code"],)).fetchone()
            if _main_disc is None:
                conn.execute(
                    "UPDATE sales_discounts SET owner='main' "
                    "WHERE owner=? AND code=?",
                    (reseller_id, _disc["code"]))
            else:
                conn.execute(
                    "UPDATE sales_discounts SET "
                    "used_count=used_count+? WHERE owner='main' "
                    "AND code=?", (_disc["c"], _disc["code"]))
                conn.execute(
                    "DELETE FROM sales_discounts WHERE owner=? "
                    "AND code=?", (reseller_id, _disc["code"]))
        # A pending order's gateway_txn is unique per
        # (owner, payment_method); moving it to main could
        # collide with a main order holding the same payment
        # and abort the delete on the unique index. Suffix
        # colliding txns first (audit trail survives), like
        # the migration/restore dedupe.
        for _order in conn.execute(
                "SELECT id,payment_method,gateway_txn "
                "FROM sales_orders WHERE owner=? "
                "AND status='pending' AND gateway_txn<>'' "
                "ORDER BY created_at,id",
                (reseller_id,)).fetchall():
            if not conn.execute(
                    "SELECT 1 FROM sales_orders WHERE "
                    "owner='main' AND payment_method=? AND "
                    "gateway_txn=?",
                    (_order["payment_method"],
                     _order["gateway_txn"])).fetchone():
                continue
            _candidate = "%s#dup-%s" % (
                _order["gateway_txn"], _order["id"])
            while conn.execute(
                    "SELECT 1 FROM sales_orders WHERE "
                    "payment_method=? AND gateway_txn=? AND "
                    "id<>? AND (owner='main' OR "
                    "(owner=? AND status='pending'))",
                    (_order["payment_method"], _candidate,
                     _order["id"], reseller_id)).fetchone():
                _candidate += "#dup"
            conn.execute(
                "UPDATE sales_orders SET gateway_txn=? "
                "WHERE id=?", (_candidate, _order["id"]))
        conn.execute("UPDATE sales_orders SET owner='main' "
                     "WHERE owner=? AND status='pending'",
                     (reseller_id,))
        conn.execute("DELETE FROM sales_orders WHERE owner=?",
                     (reseller_id,))
        conn.execute("DELETE FROM sales_offers WHERE owner=?",
                     (reseller_id,))
        conn.execute("DELETE FROM sales_bot_users WHERE scope=?",
                     (reseller_id,))
        conn.execute("DELETE FROM sales_bot_sessions WHERE scope=?",
                     (reseller_id,))
        conn.execute(
            "DELETE FROM reseller_wallet_tx WHERE reseller_id=?",
            (reseller_id,))
        conn.execute(
            "DELETE FROM reseller_user_billing WHERE reseller_id=?",
            (reseller_id,))
        conn.execute(
            "DELETE FROM reseller_wallets WHERE reseller_id=?",
            (reseller_id,))
        for _tbl in ("sales_bot_config", "sales_bot_admins",
                     "sales_admin_log",
                     "sales_scheduled_broadcasts"):
            conn.execute("DELETE FROM %s WHERE scope=?" % _tbl,
                         (reseller_id,))
        conn.execute("DELETE FROM dns_trial_claims WHERE scope=?",
                     (reseller_id,))
        conn.execute("DELETE FROM sales_reminders WHERE owner=?",
                     (reseller_id,))
        conn.execute("DELETE FROM reseller_nodes WHERE reseller_id=?",
                     (reseller_id,))
        conn.execute("DELETE FROM reseller_sessions "
                     "WHERE reseller_id=?", (reseller_id,))
        conn.execute("DELETE FROM resellers WHERE id=?", (reseller_id,))
        _bump_all_gateway_configs(conn, now)
        conn.commit()
        return redirect(req, "/admin/resellers?msg=reseller_deleted")
    return _resellers_error(req, "Invalid action." if en else
                           "عملیات نامعتبر.", status=404)


# --- admin: all assigned users -------------------------------------------

def _node_select_html(conn, lang, now, node_ids=None):
    """Node <select> for the add-user form, with plain status labels.

    Returns (html, has_usable). Disabled/unapproved nodes are shown
    disabled with the reason; offline nodes stay selectable (the user
    is created and applies when the node reconnects) but are labelled
    offline and a clear note is shown. No node at all -> clear note,
    no redirect to the nodes page.
    """
    en = lang == "en"
    if node_ids is None:
        nodes = conn.execute(
            "SELECT n.*, g.name AS gateway_name, g.enabled AS gw_enabled,"
            " g.approval_status, g.last_heartbeat_at,"
            " g.owner_reseller_id FROM nodes n"
            " JOIN gateways g ON g.id=n.gateway_id"
            " WHERE g.owner_reseller_id='' ORDER BY n.rowid").fetchall()
    else:
        nodes = []
        for node_id in node_ids:
            node = get_logical_node(conn, node_id)
            if node is None:
                continue
            gateway = get_gateway(conn, node["gateway_id"])
            nodes.append((node, gateway))
        nodes = [dict(n, gateway_name=(g["name"] if g else "—"),
                      gw_enabled=(g["enabled"] if g else 0),
                      approval_status=(g["approval_status"] if g else ""),
                      last_heartbeat_at=(g["last_heartbeat_at"]
                                         if g else None))
                 for n, g in nodes]
    options = []
    usable = online_any = 0
    for node in nodes:
        approved = node["approval_status"] == "approved"
        enabled = bool(node["enabled"]) and bool(node["gw_enabled"]) \
            and approved
        online = enabled and bool(node["last_heartbeat_at"]) and \
            now - int(node["last_heartbeat_at"]) <= \
            NODE_ONLINE_WINDOW_SECONDS
        if not approved:
            status = "در انتظار تأیید" if not en else "pending approval"
        elif not enabled:
            status = "غیرفعال" if not en else "disabled"
        elif online:
            status = "آنلاین" if not en else "online"
        else:
            status = "آفلاین" if not en else "offline"
        usable += 1 if enabled else 0
        online_any += 1 if online else 0
        options.append(
            '<option value="%s"%s>%s — %s · %s</option>'
            % (esc(node["id"]), "" if enabled else " disabled",
               esc(node["name"]), esc(node["gateway_name"]), status))
    if not nodes:
        note = ("هنوز نودی وصل نشده است؛ اول یک نود وصل کنید تا "
                "بتوانید کاربر بسازید." if not en else
                "No node is connected yet; connect a node first to "
                "create users.")
    elif not usable:
        note = ("هیچ نود فعالی نیست؛ نودها غیرفعال یا در انتظار "
                "تأییدند." if not en else
                "No active node; nodes are disabled or pending "
                "approval.")
    elif not online_any:
        note = ("نود انتخابی الان آفلاین است؛ کاربر ساخته می‌شود و "
                "وقتی نود وصل شود فعال می‌شود." if not en else
                "The selected node is offline now; the user is "
                "created and activates when the node reconnects.")
    else:
        note = ""
    html = ('<label>%s *</label><select name="node_id" required>%s'
            '</select>%s'
            % ("Node" if en else "نود", "".join(options),
               ('<p class="muted small">%s</p>' % note) if note else ""))
    return html, bool(usable)


def handle_admin_users(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    now = app.now()
    csrf = req.csrf_token()
    query = (req.query.get("q") or "").strip()
    # Admin users section lists every user: the admin's own and
    # every reseller's, with no owner filter. LEFT JOINs keep a
    # user visible even if its node/gateway row is gone.
    rows_data = conn.execute(
        "SELECT u.*, n.name AS node_name, n.tenant_id, "
        "g.name AS gateway_name, r.username AS reseller_username, "
        "r.name AS reseller_name "
        "FROM node_users u LEFT JOIN nodes n ON n.id=u.node_id "
        "LEFT JOIN gateways g ON g.id=n.gateway_id "
        "LEFT JOIN resellers r ON r.id=u.reseller_id "
        "ORDER BY u.rowid").fetchall()
    if query:
        rows_data = [u for u in rows_data
                     if query.lower() in (
                         u["username"] + " " + u["customer"] + " "
                         + (u["reseller_username"] or "") + " "
                         + (u["reseller_name"] or "")).lower()]
    rows = []
    modals = []
    counts = {"active": 0, "disabled": 0, "expired": 0}
    for user in rows_data:
        uid = esc(user["id"])
        status = user_status_key(user, now)
        counts[status] = counts.get(status, 0) + 1
        labels = {"active": ("Active" if en else "فعال", "b-active"),
                  "disabled": ("Disabled" if en else "غیرفعال",
                               "b-disabled"),
                  "expired": ("Expired" if en else "منقضی", "b-expired")}
        slabel, scss = labels[status]
        menu = ['<button class="menu-item" type="button" '
                'data-open="edit-user-%s">%s</button>'
                % (uid, "Edit / renew" if en else "ویرایش / تمدید"),
                menu_link("/sub/%s" % esc(
                    ensure_user_sub_token(app, conn, user)),
                    "Subscription page" if en else "صفحهٔ اشتراک"),
                menu_action(
                    csrf, "/admin/nodes/users/%s/extend" % uid,
                    "Extend 30 days" if en else "تمدید ۳۰ روزه")]
        if user["enabled"]:
            menu.append(menu_action(
                csrf, "/admin/nodes/users/%s/disable" % uid,
                "Disable" if en else "غیرفعال‌کردن"))
        else:
            menu.append(menu_action(
                csrf, "/admin/nodes/users/%s/enable" % uid,
                "Enable" if en else "فعال‌کردن"))
        menu.append("")
        menu.append(menu_action(
            csrf, "/admin/nodes/users/%s/delete" % uid,
            "Delete" if en else "حذف", danger=True,
            confirm=("Delete this user?" if en else
                     "این کاربر حذف شود؟"),
            confirm_ok="Delete" if en else "حذف"))
        # Creator label beside the user: reseller-created users
        # say so in plain words; admin-created users carry no
        # reseller label at all.
        if user["reseller_id"]:
            reseller_display = (
                (user["reseller_name"] or "").strip()
                or user["reseller_username"]
                or str(user["reseller_id"])[:8])
            creator_label = (
                "Reseller %s created this user" % reseller_display
                if en else
                "%s نماینده این کاربر را ساخته است"
                % reseller_display)
            creator_html = ('<span class="sub">%s</span>'
                            % esc(creator_label))
            owner_label = reseller_display
        else:
            creator_html = ""
            owner_label = "Admin" if en else "مدیر"
        rows.append(
            '<tr><td data-label="%s"><b>%s</b>'
            '<span class="sub">%s</span>%s</td>'
            '<td data-label="%s">%s<span class="sub">%s · %s</span></td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s"><span class="mono">%s</span></td>'
            '<td data-label="%s" class="usage-cell">'
            '<span class="mono">%s</span></td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s"><span class="badge %s">%s</span></td>'
            '<td class="actions-cell">%s</td></tr>'
            % ("User / customer" if en else "کاربر / مشتری",
               esc(user["username"]), esc(user["customer"] or "—"),
               creator_html,
               "Node" if en else "نود",
               esc(user["node_name"] or "—"),
               esc(user["gateway_name"] or "—"),
               esc(user["tenant_id"] or "—"),
               "Created by" if en else "ساخته‌شده توسط",
               esc(owner_label),
               "Plan" if en else "پلن",
               esc(plan_label(user["plan"], lang)),
               "Registered IP" if en else "IP ثبت‌شده",
               esc(registered_ip_summary(user, lang)),
               "Usage / cap" if en else "مصرف / سقف",
               esc("%s / %s" % (
                   human_bytes(user["usage_bytes"]),
                   human_bytes(user["traffic_cap_bytes"])
                   if user["traffic_cap_bytes"] else "∞")),
               "Expiry" if en else "انقضا",
               esc(fmt_ts(user["expires_at"]))
               if user["expires_at"] else "—",
               "Status" if en else "وضعیت", scss, slabel,
               dots_menu(menu)))
        cap_gb = (user["traffic_cap_bytes"] or 0) / float(1024 ** 3)
        expires_value = ""
        if user["expires_at"]:
            expires_value = datetime.fromtimestamp(
                int(user["expires_at"]), TEHRAN).strftime("%Y-%m-%dT%H:%M")
        modals.append(modal(
            "edit-user-%s" % uid,
            "Edit assigned user" if en else "ویرایش کاربر اختصاص‌یافته",
            '<form method="post" action="/admin/nodes/users/%s/edit">'
            '%s%s%s<div class="form-foot">'
            '<button class="btn ghost" type="button" data-close>%s'
            '</button><button class="btn" type="submit">%s</button>'
            '</div></form>'
            % (uid, csrf_field(csrf),
               _user_form_fields(lang, {
                   "customer": user["customer"],
                   "username": user["username"], "plan": user["plan"],
                   "registered_ip": user["registered_ip"],
                   "traffic_cap_gb": ("%g" % cap_gb) if cap_gb else "0",
                   "max_clients": user["max_clients"] or 0,
                   "expires_at_input": expires_value,
                   "download_enabled": (
                       1 if user_download_enabled(user) else 0),
                   "note": user["note"],
                   "traffic_reset_cycle": user["traffic_reset_cycle"],
                   "custom_policies": (
                       user["custom_policies"]
                       if "custom_policies" in user.keys() else ""),
                   "reset_usage_action":
                       "/admin/nodes/users/%s/reset-usage" % uid}),
               _reg_password_note(app, conn, user, lang,
                   "/admin/nodes/users/%s/regen-reg-password" % uid),
               "Cancel" if en else "لغو", "Save" if en else "ذخیره"),
            lang=lang))

    def stat(label, value):
        return ('<div class="stat"><div class="label">%s</div>'
                '<div class="value">%s</div></div>' % (esc(label), value))

    node_select, has_usable = _node_select_html(conn, lang, now)
    add_modal = modal(
        "add-user-modal", "Add user" if en else "افزودن کاربر",
        '<form method="post" action="/admin/nodes/users/new">%s'
        '<input type="hidden" name="return_to" value="users">%s%s'
        '<div class="form-foot">'
        '<button class="btn ghost" type="button" data-close>%s</button>'
        '<button class="btn" type="submit"%s>%s</button></div></form>'
        % (csrf_field(csrf), node_select,
           _user_form_fields(lang, {"plan": "gaming"}),
           "Cancel" if en else "لغو",
           "" if has_usable else " disabled",
           "Add user" if en else "افزودن کاربر"),
        lang=lang)
    msg = req.query.get("msg", "")
    body = (
        (alert_html("ok", msg_text(req, msg)) if msg in MSG_FA else "")
        + _created_user_delivery(
            app, conn, req, lang, rows_data, "/admin/nodes/users")
        + '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div>'
        '<button class="btn" type="button" '
        'data-open="add-user-modal">+ %s</button></div>'
        % (t(lang, "users"),
           ("Assigned users across all gateways and resellers."
            if en else
            "کاربران اختصاص‌یافته روی همهٔ سرورهای نود و نماینده‌ها."),
           "Add user" if en else "افزودن کاربر")
        + '<div class="stats">%s%s%s%s</div>'
        % (stat("Total" if en else "کل", len(rows_data)),
           stat("Active" if en else "فعال", counts["active"]),
           stat("Disabled" if en else "غیرفعال", counts["disabled"]),
           stat("Expired" if en else "منقضی", counts["expired"]))
        + '<form class="toolbar" method="get" action="/admin/users">'
        '<span class="search">%s<input type="text" name="q" value="%s" '
        'placeholder="%s"></span>'
        '<button class="btn ghost" type="submit">%s</button></form>'
        % (icon("search"), esc(query),
           "Search username/customer…" if en else
           "جست‌وجوی نام کاربری/مشتری…",
           "Search" if en else "جست‌وجو")
        + '<div class="card">%s</div>'
        % (('<div class="table-wrap">'
            '<table class="responsive node-table"><thead><tr>'
            '<th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th>'
            '<th>%s</th><th>%s</th><th>%s</th><th></th></tr></thead>'
            '<tbody>%s</tbody></table></div>'
            % ("User / customer" if en else "کاربر / مشتری",
               "Node" if en else "نود",
               "Created by" if en else "ساخته‌شده توسط",
               "Plan" if en else "پلن",
               "Registered IP" if en else "IP ثبت‌شده",
               "Usage / cap" if en else "مصرف / سقف",
               "Expiry" if en else "انقضا",
               "Status" if en else "وضعیت", "".join(rows)))
           if rows else
           '<div class="empty">%s</div>' % (
               "No assigned user found." if en else
               "کاربر اختصاص‌یافته‌ای پیدا نشد."))
        + add_modal + "".join(modals))
    return respond(req, 200, page(req, t(lang, "users"), body,
                                  authed=True, csrf=csrf))


# --- reseller self-service -------------------------------------------------

def current_reseller(app, req, conn):
    token = req.cookies.get("wpd_reseller_session", "")
    if not token:
        return None
    row = conn.execute(
        "SELECT r.* FROM reseller_sessions s "
        "JOIN resellers r ON r.id=s.reseller_id "
        "WHERE s.token_hash=? AND s.expires_at>?",
        (hashlib.sha256(token.encode()).hexdigest(),
         app.now())).fetchone()
    return row


def reseller_page(req, reseller, title, body, csrf=""):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    direction = "rtl" if lang == "fa" else "ltr"
    neon = normalize_neon_color(reseller["neon_color"]) or \
        normalize_neon_color(getattr(req, "neon", "")) or DEFAULT_NEON
    brand = reseller["brand_name"] or "RMD PANEL"
    path = getattr(req, "path", "")
    sales_item = sales_sidebar_item(
        lang, "/reseller/sales", path, getattr(req, "query", {}),
        reseller["id"])
    links = (
        side_section("Main menu" if en else "منوی اصلی")
        + side_link("/reseller", "dashboard",
                    "Dashboard" if en else "داشبورد",
                    path == "/reseller")
        + side_section("Management" if en else "مدیریت")
        + side_link("/reseller/users", "users",
                    "Users" if en else "کاربران",
                    path.startswith("/reseller/users"))
        + side_link("/reseller/wallet", "wallet",
                    "Panel wallet" if en else "کیف پول پنل",
                    path.startswith("/reseller/wallet"))
        + side_link("/reseller/nodes", "nodes",
                    "My node" if en else "نود من",
                    path.startswith("/reseller/nodes"))
        + side_section("Configuration" if en else "پیکربندی")
        + side_collapsible(
            "settings", "Settings" if en else "تنظیمات",
            "".join(
                side_sub_link(
                    "/reseller/settings?tab=" + key,
                    {"profile": "profile", "theme": "theme",
                     "domain": "domain", "bot": "bot",
                     "prices": "prices", "texts": "texts",
                     "security": "security",
                     "stats": "stats"}[key],
                    label_en if en else label_fa,
                    path.startswith("/reseller/settings")
                    and (getattr(req, "query", {}) or {}).get(
                        "tab", "profile") == key)
                for key, label_en, label_fa in RESELLER_SETTING_TABS),
            open_=path.startswith("/reseller/settings"),
            active=path.startswith("/reseller/settings"))
        + side_collapsible(
            "theme",
            "Subscription themes" if en else "تم‌های اشتراک",
            side_sub_link(
                "/reseller/themes?tab=builtin", "theme",
                "Exclusive templates" if en else "تمپلیت‌های اختصاصی",
                path.startswith("/reseller/themes")
                and (getattr(req, "query", {}) or {}).get(
                    "tab", "builtin") == "builtin")
            + side_sub_link(
                "/reseller/themes?tab=import", "import",
                "Import template" if en else "وارد کردن تم",
                path.startswith("/reseller/themes")
                and (getattr(req, "query", {}) or {}).get(
                    "tab", "") == "import"),
            open_=path.startswith("/reseller/themes"),
            active=path.startswith("/reseller/themes"))
        + sales_item)
    lang_switch = ('<span class="lang-switch">'
                   '<a href="/lang/en"%s>EN</a> · '
                   '<a href="/lang/fa"%s>FA</a></span>'
                   % (' class="on"' if en else "",
                      ' class="on"' if not en else ""))
    html_doc = (
        '<!DOCTYPE html><html lang="%s" dir="%s"><head>'
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<link rel="preload" href="/assets/vazirmatn-var.woff2" as="font" type="font/woff2" crossorigin>'
        '<title>%s — %s</title>'
        '<link rel="icon" href="/assets/rambod-panel.svg">'
        '<style>:root{--neon:%s}%s</style></head>'
        '<body><div class="shell">'
        '<input class="nav-toggle" type="checkbox" id="nav-toggle">'
        '<label class="scrim" for="nav-toggle" aria-hidden="true"></label>'
        '<aside class="sidebar">'
        '<a class="side-brand" href="/reseller">'
        '<img src="/assets/rambod-panel.svg" alt="" '
        'onerror="this.style.display=\'none\'">'
        '<span><span class="name">%s</span><br>'
        '<span class="sub">%s</span></span>'
        '<span class="chev">⌄</span></a>'
        '<nav class="side-nav">%s</nav>'
        '<div class="side-foot">'
        '<img src="/assets/rambod-panel.svg" alt="" '
        'onerror="this.style.display=\'none\'">'
        '<span>Version</span><span class="ver">%s</span>'
        '</div></aside>'
        '<div class="main-wrap"><div class="topbar">'
        '<label class="hamburger" for="nav-toggle" aria-label="Menu">☰</label>'
        '<span class="top-actions">%s'
        '<details class="profile"><summary>'
        '<span class="avatar">%s</span>'
        '<span class="who"><b>%s</b><span>%s</span></span></summary>'
        '<div class="menu">'
        '<form method="post" action="/reseller/logout">%s'
        '<button class="menu-item" type="submit">%s</button></form>'
        '</div></details></span></div>'
        '<main>%s</main></div></div>%s%s</body></html>'
        % (lang, direction, esc(title), esc(brand), neon, CSS,
           esc(brand), "Reseller panel" if en else "پنل نمایندگی",
           links, PANEL_VERSION, lang_switch,
           esc((reseller["username"] or "R")[:1].upper()),
           esc(reseller["username"]),
           "Reseller" if en else "نماینده",
           csrf_field(csrf), "Log out" if en else "خروج",
           body, confirm_modal_html(lang), PAGE_JS))
    return translate_ui(html_doc, lang).encode("utf-8")


def reseller_login_page(req, error="", status=200):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    body = (
        '<div class="brand-hero">'
        '<img src="/assets/rambod-panel.svg" alt="RMD PANEL" '
        'onerror="this.style.display=\'none\'"></div>'
        '<div class="card"><h1>%s</h1>'
        '<p class="muted">RMD PANEL — %s</p>%s'
        '<form method="post" action="/reseller/login">%s'
        '<label>%s</label>'
        '<input type="text" name="username" dir="ltr" required '
        'autofocus autocomplete="username">'
        '<label>%s</label>'
        '<input type="password" name="password" required '
        'autocomplete="current-password">'
        '<div class="form-foot"><button class="btn block" '
        'type="submit">%s</button></div></form></div>'
        % ("Reseller login" if en else "ورود نماینده",
           "Reseller panel" if en else "پنل نمایندگی",
           alert_html("err", error) if error else "",
           csrf_field(req.csrf_token()),
           "Username" if en else "نام کاربری",
           "Password" if en else "رمز عبور",
           "Log in" if en else "ورود"))
    return respond(req, status, page(
        req, "Reseller login" if en else "ورود نماینده", body))


def handle_reseller_login(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    if req.method == "GET":
        if current_reseller(app, req, conn) is not None:
            return redirect(req, "/reseller")
        return reseller_login_page(req)
    if not req.csrf_ok():
        return reseller_login_page(
            req, "Invalid request (CSRF)." if en else
            "درخواست نامعتبر است (CSRF).", status=403)
    username = (req.form.get("username") or "").strip().lower()
    # Same configured lockout as the master sign-in, per IP and
    # per username: rotating IPs cannot guess one reseller's
    # password without limit.
    login_subject = hashlib.sha256(
        ("reseller_login:" + username).encode()).hexdigest()
    if app.lockout_retry_after(
            conn, [("reseller_login", req.ip, ""),
                   ("reseller_login", req.ip, login_subject)]):
        return reseller_login_page(
            req, "Too many failed attempts; try again later." if en
            else "تلاش‌های ناموفق زیاد است؛ کمی بعد دوباره تلاش کنید.",
            status=429)
    password = req.form.get("password") or ""
    reseller = conn.execute(
        "SELECT * FROM resellers WHERE username=?",
        (username,)).fetchone()
    if reseller is None or not check_password(
            password, reseller["password_hash"]):
        app.record_attempt(conn, "reseller_login", req.ip, False,
                           subject=login_subject)
        conn.commit()
        return reseller_login_page(
            req, "Wrong username or password." if en else
            "نام کاربری یا رمز عبور اشتباه است.", status=401)
    if not reseller_active(reseller, app.now()):
        app.record_attempt(conn, "reseller_login", req.ip, False,
                           subject=login_subject)
        conn.commit()
        return reseller_login_page(
            req, "This reseller account is disabled or expired."
            if en else
            "این حساب نمایندگی غیرفعال یا منقضی است.", status=403)
    token = secrets.token_urlsafe(32)
    ttl = session_ttl_seconds(conn)
    conn.execute(
        "INSERT INTO reseller_sessions(token_hash,reseller_id,"
        "created_at,expires_at) VALUES(?,?,?,?)",
        (hashlib.sha256(token.encode()).hexdigest(), reseller["id"],
         app.now(), app.now() + ttl))
    app.clear_attempts(conn, [("reseller_login", req.ip, ""),
                              ("reseller_login", req.ip,
                               login_subject)])
    conn.commit()
    req.set_cookie("wpd_reseller_session", token, max_age=ttl)
    return redirect(req, "/reseller")


def _reseller_guard(app, req, conn):
    """(reseller, error_response). Expired/disabled loses access."""
    reseller = current_reseller(app, req, conn)
    if reseller is None:
        return None, redirect(req, "/reseller/login")
    if not reseller_active(reseller, app.now()):
        return None, redirect(req, "/reseller/login")
    if req.method == "POST" and not req.csrf_ok():
        return None, respond(req, 403, reseller_page(
            req, reseller, "Error",
            alert_html("err", "Invalid request (CSRF)."
                       if getattr(req, "lang", "en") == "en" else
                       "درخواست نامعتبر است (CSRF)."),
            csrf=req.csrf_token()))
    return reseller, None


def _reseller_nodes_error(req, reseller, message, status=400):
    lang = getattr(req, "lang", "en")
    body = (alert_html("err", message)
            + '<p><a href="/reseller/nodes">%s</a></p>'
            % ("Back to my node" if lang == "en" else
               "بازگشت به نود من"))
    return respond(req, status, reseller_page(
        req, reseller, "My node" if lang == "en" else "نود من",
        body, csrf=req.csrf_token()))


def _own_gateway_or_none(conn, reseller, gateway_id):
    gateway = get_gateway(conn, gateway_id)
    if gateway is None or gateway["owner_reseller_id"] != reseller["id"]:
        return None
    return gateway


def _ensure_own_logical_node(conn, reseller, gateway, now):
    existing = logical_nodes_of(conn, gateway["id"])
    if existing:
        conn.execute(
            "UPDATE gateways SET default_node_done=1 WHERE id=?",
            (gateway["id"],))
        return existing[0]
    if gateway["default_node_done"]:
        return None
    tenant = "rs-%s-%s" % (
        re.sub(r"[^a-z0-9]+", "-", reseller["username"].lower())
        .strip("-")[:32] or "node", secrets.token_hex(3))
    node_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        (node_id, gateway["id"], tenant,
         gateway["name"], "gaming", now, now))
    conn.execute(
        "UPDATE gateways SET default_node_done=1 WHERE id=?",
        (gateway["id"],))
    return get_logical_node(conn, node_id)


def _reseller_join_code_page(req, reseller, gateway, raw_code):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    command = ("curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/"
               "install-rmd-node.sh -o install-rmd-node.sh && "
               "sudo bash install-rmd-node.sh install")
    body = (
        '<div class="page-head"><h1>%s</h1></div>'
        '<div class="card"><h2>%s</h2>'
        '<p>%s</p><div class="keybox">%s</div>'
        '<p class="muted small">%s</p>'
        '<h3>%s</h3><div class="keybox">%s</div>'
        '<ol><li>%s</li><li>%s</li><li>%s</li></ol>'
        '<p><a class="btn" href="/reseller/nodes">%s</a></p></div>'
        % ("Connect my node" if en else "اتصال نود من",
           esc(gateway["name"]),
           "One-time join code (shown once, expires in 30 minutes):"
           if en else
           "کد اتصال یک‌بارمصرف (فقط همین یک بار، انقضا ۳۰ دقیقه):",
           esc(raw_code),
           "Do not share this code. It binds the server only to "
           "your reseller account." if en else
           "این کد را به کسی ندهید؛ سرور فقط به حساب نمایندگی شما "
           "وصل می‌شود.",
           "Run on your Ubuntu/Debian server" if en else
           "روی سرور اوبونتو/دبیان خودتان اجرا کنید",
           esc(command),
           "Run the command as root." if en else
           "دستور را با دسترسی root اجرا کنید.",
           ("The installer asks for the node name first; then, when "
            "asked for the panel address, enter %s and paste the "
            "join code above." % ("https://" + (getattr(req, "host", "") or CONNECT_DOMAIN))) if en else
           ("نصاب اول اسم نود را می‌پرسد؛ بعد وقتی آدرس پنل را "
            "خواست، %s را وارد کنید و کد بالا را بزنید."
            % ("https://" + (getattr(req, "host", "") or CONNECT_DOMAIN))),
           "Come back here and approve the pending server. "
           "Until approval, no user service or config is active."
           if en else
           "برگردید همین‌جا و سرور در انتظار تأیید را تأیید کنید. "
           "تا قبل از تأیید، سرویس و تنظیمات کاربر فعال نیست.",
           "Back to my node" if en else "بازگشت به نود من"))
    return respond(req, 200, reseller_page(
        req, reseller, "Connect my node" if en else "اتصال نود من",
        body, csrf=req.csrf_token()))


def handle_reseller_nodes(app, req, conn, reseller):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    now = app.now()
    csrf = req.csrf_token()
    mode = reseller_node_mode(reseller)
    if mode != "own":
        allowed = reseller_allowed_node_ids(conn, reseller["id"])
        cards = []
        for node_id in allowed:
            node = get_logical_node(conn, node_id)
            if node is None:
                continue
            gateway = get_gateway(conn, node["gateway_id"])
            cards.append(
                '<div class="card"><h2>%s</h2><p class="muted small">'
                '%s · <span class="mono">%s</span></p></div>'
                % (esc(node["name"]),
                   esc(gateway["name"] if gateway else "—"),
                   esc(node["tenant_id"])))
        body = (
            '<div class="page-head"><div><h1>%s</h1>'
            '<div class="sub">%s</div></div></div>'
            '<div class="card"><h2>%s</h2><p>%s</p></div>%s'
            % ("My node" if en else "نود من",
               "Master panel nodes" if en else "نود پنل مستر",
               "You use master panel nodes" if en else
               "شما از نود پنل مستر استفاده می‌کنید",
               "The admin selected the master nodes below for your "
               "account. You cannot connect your own server in this "
               "mode; ask the admin to switch your node source."
               if en else
               "مدیر نودهای مستر زیر را برای حساب شما انتخاب کرده "
               "است. در این حالت نمی‌توانید سرور خودتان را وصل کنید؛ "
               "برای تغییر منبع نود با مدیر هماهنگ کنید.",
               "".join(cards) or
               '<div class="card"><div class="empty">%s</div></div>'
               % ("No master node assigned yet." if en else
                  "هنوز نود مستری اختصاص داده نشده است.")))
        return respond(req, 200, reseller_page(
            req, reseller, "My node" if en else "نود من", body,
            csrf=csrf))
    gateways = reseller_gateway_rows(conn, reseller["id"])
    cards = []
    for gateway in gateways:
        gid = esc(gateway["id"])
        nodes = logical_nodes_of(conn, gateway["id"])
        users_count = conn.execute(
            "SELECT COUNT(*) AS c FROM node_users u JOIN nodes n "
            "ON n.id=u.node_id WHERE n.gateway_id=? AND "
            "u.reseller_id=?", (gateway["id"], reseller["id"])
        ).fetchone()["c"]
        online = gateway_online(gateway, now) and \
            gateway["approval_status"] == "approved" and \
            gateway["enabled"]
        status = ('<span class="badge b-active">%s</span>'
                  % ("Online" if en else "آنلاین")) if online else \
            ('<span class="badge b-disabled">%s</span>'
             % ("Disabled" if en else "غیرفعال")) \
            if not gateway["enabled"] else \
            ('<span class="badge b-expired">%s</span>'
             % ("Offline / pending" if en else "آفلاین / در انتظار"))
        actions = []
        if gateway["approval_status"] == "pending_approval":
            actions.append(
                '<form method="post" action="/reseller/nodes/'
                'gateways/%s/approve">%s<button class="btn small" '
                'type="submit">%s</button></form>'
                '<form method="post" action="/reseller/nodes/'
                'gateways/%s/reject">%s<button class="btn ghost small" '
                'type="submit">%s</button></form>'
                % (gid, csrf_field(csrf),
                   "Approve this server" if en else "تأیید این سرور",
                   gid, csrf_field(csrf),
                   "Reject" if en else "رد کردن"))
        actions.append(
            '<form method="post" action="/reseller/nodes/gateways/'
            '%s/join-code">%s<button class="btn ghost small" '
            'type="submit">%s</button></form>'
            % (gid, csrf_field(csrf),
               "New join code" if en else "کد اتصال جدید"))
        toggle = "disable" if gateway["enabled"] else "enable"
        actions.append(
            '<form method="post" action="/reseller/nodes/gateways/'
            '%s/%s">%s<button class="btn ghost small" '
            'type="submit">%s</button></form>'
            % (gid, toggle, csrf_field(csrf),
               ("Disable node" if en else "غیرفعال‌کردن نود")
               if gateway["enabled"] else
               ("Enable node" if en else "فعال‌کردن نود")))
        node_rows = []
        for node in nodes:
            nid = esc(node["id"])
            node_toggle = "disable" if node["enabled"] else "enable"
            node_rows.append(
                '<tr><td data-label="%s"><b>%s</b>'
                '<span class="sub mono">%s</span></td>'
                '<td data-label="%s">%s</td>'
                '<td class="actions-cell"><form method="post" '
                'action="/reseller/nodes/logical/%s/%s">%s'
                '<button class="btn ghost small" type="submit">%s'
                '</button></form></td></tr>'
                % ("Logical node" if en else "نود",
                   esc(node["name"]), esc(node["tenant_id"]),
                   "Status" if en else "وضعیت",
                   ("Enabled" if en else "فعال")
                   if node["enabled"] else
                   ("Disabled" if en else "غیرفعال"),
                   nid, node_toggle, csrf_field(csrf),
                   ("Disable" if en else "غیرفعال")
                   if node["enabled"] else
                   ("Enable" if en else "فعال")))
        cards.append(
            '<div class="card"><div class="page-head"><div>'
            '<h2>%s %s</h2><div class="sub">%s · %s · %s: %d</div>'
            '</div></div>'
            '<dl><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd>'
            '<dt>%s</dt><dd class="mono">%s</dd>'
            '<dt>%s</dt><dd>%s</dd></dl>'
            '<div class="card-foot">%s</div>'
            '<div class="table-wrap"><table class="responsive">'
            '<tbody>%s</tbody></table></div>'
            '<form method="post" action="/reseller/nodes/logical/new">'
            '%s<input type="hidden" name="gateway_id" value="%s">'
            '<div class="grid2"><div><label>%s</label>'
            '<input type="text" name="name" maxlength="80" required>'
            '</div><div><label>%s</label><select name="plan">%s'
            '</select></div></div>'
            '<div class="form-foot"><button class="btn ghost small" '
            'type="submit">%s</button></div></form></div>'
            % (esc(gateway["name"]), status,
               _approval_badge(gateway, lang),
               ("Last heartbeat %s" % ago_text(
                   gateway["last_heartbeat_at"], now, lang)) if en
               else ("آخرین اتصال خودکار %s" % ago_text(
                   gateway["last_heartbeat_at"], now, lang)),
               "My users" if en else "کاربران من", users_count,
               "Server IP" if en else "IP سرور",
               esc(gateway["server_ip"] or
                   gateway["last_reported_ip"] or "—"),
               "Domain" if en else "دامنه",
               esc(gateway["domain"] or
                   gateway["last_reported_domain"] or "—"),
               "Instance" if en else "شناسه نصب",
               esc(gateway["instance_id"] or "—"),
               "Usage" if en else "مصرف",
               esc(human_bytes(gateway["usage_bytes"])),
               "".join(actions), "".join(node_rows),
               csrf_field(csrf), gid,
               "New logical node name" if en else
               "نام نود جدید",
               "Plan" if en else "پلن",
               "".join('<option value="%s">%s</option>'
                       % (plan, esc(plan_label(plan, lang)))
                       for plan in reseller_allowed_plans(reseller)),
               "Add logical node" if en else "افزودن نود"))
    msg = req.query.get("msg", "")
    body = (
        (alert_html("ok", msg_text(req, msg)) if msg in MSG_FA else "")
        + '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div></div>'
        % ("My node" if en else "نود من",
           "Your own server, bound only to your account. New users "
           "and bot sales use only these nodes." if en else
           "سرور خودتان، فقط متصل به حساب شما. کاربران جدید و فروش "
           "ربات فقط روی همین نودها هستند.")
        + '<div class="card"><h2>%s</h2><p class="muted small">%s</p>'
        '<form method="post" action="/reseller/nodes/gateways/new">%s'
        '<label>%s</label><input type="text" name="name" '
        'maxlength="80" placeholder="%s" required>'
        '<div class="form-foot"><button class="btn" type="submit">'
        '%s</button></div></form></div>'
        % ("Add my server" if en else "افزودن سرور من",
           "Create a one-time code, run the installer on your "
           "server, then approve it here. The installer checks "
           "ports 53/80/443 before changing anything and does not "
           "touch other services." if en else
           "کد یک‌بارمصرف بسازید، اسکریپت را روی سرورتان بزنید و "
           "بعد همین‌جا تأییدش کنید. اسکریپت قبل از هر تغییر "
           "پورت‌های 53/80/443 را بررسی می‌کند و به سرویس‌های دیگر "
           "دست نمی‌زند.",
           csrf_field(csrf),
           "Server name" if en else "نام سرور",
           "my-node-1",
           "Create join code" if en else "ساخت کد اتصال")
        + ("".join(cards) or
           '<div class="card"><div class="empty">%s</div></div>'
           % ("No own node yet." if en else
              "هنوز نود خودتان را وصل نکرده‌اید.")))
    return respond(req, 200, reseller_page(
        req, reseller, "My node" if en else "نود من", body,
        csrf=csrf))


def handle_reseller_gateway_create(app, req, conn, reseller):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    if reseller_node_mode(reseller) != "own":
        return _reseller_nodes_error(
            req, reseller,
            "Your account uses master panel nodes." if en else
            "حساب شما از نود پنل مستر استفاده می‌کند.", status=403)
    name = (req.form.get("name") or "").strip()[:80]
    if not name:
        return _reseller_nodes_error(
            req, reseller, "Server name is required." if en else
            "نام سرور لازم است.")
    now = app.now()
    gateway_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO gateways(id,name,owner_reseller_id,created_at,"
        "updated_at) VALUES(?,?,?,?,?)",
        (gateway_id, name, reseller["id"], now, now))
    gateway = get_gateway(conn, gateway_id)
    _ensure_own_logical_node(conn, reseller, gateway, now)
    raw_code = issue_gateway_join_code(app, conn, gateway_id)
    log_node_event(conn, gateway_id, "reseller_gateway_created",
                   "reseller=%s" % reseller["username"], req.ip, now)
    conn.commit()
    return _reseller_join_code_page(
        req, reseller, get_gateway(conn, gateway_id), raw_code)


def handle_reseller_gateway_action(app, req, conn, reseller,
                                   gateway_id, action):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    gateway = _own_gateway_or_none(conn, reseller, gateway_id)
    if gateway is None:
        return _reseller_nodes_error(
            req, reseller, "Node not found." if en else
            "نود پیدا نشد.", status=404)
    now = app.now()
    if action == "join-code":
        raw_code = issue_gateway_join_code(app, conn, gateway_id)
        log_node_event(conn, gateway_id, "join_code_issued",
                       "reseller=%s" % reseller["username"],
                       req.ip, now)
        conn.commit()
        return _reseller_join_code_page(
            req, reseller, gateway, raw_code)
    if action == "approve":
        if gateway["approval_status"] != "pending_approval":
            return _reseller_nodes_error(
                req, reseller,
                "This server is not pending approval." if en else
                "این سرور در انتظار تأیید نیست.")
        final_credential = new_gateway_credential()
        conn.execute(
            "UPDATE gateways SET approval_status='approved',"
            "approved_at=?,rejected_at=NULL,credential_hash=?,"
            "pending_credential_enc=? WHERE id=?",
            (now, node_secret_hash(final_credential),
             encrypt_secret(app, final_credential), gateway_id))
        _ensure_own_logical_node(conn, reseller, gateway, now)
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "approved",
                       "reseller=%s instance=%s ip=%s" % (
                           reseller["username"],
                           gateway["instance_id"] or "-",
                           gateway["last_reported_ip"] or "-"),
                       req.ip, now)
        conn.commit()
        return redirect(req, "/reseller/nodes?msg=gateway_approved")
    if action == "reject":
        if gateway["approval_status"] != "pending_approval":
            return _reseller_nodes_error(
                req, reseller,
                "This server is not pending approval." if en else
                "این سرور در انتظار تأیید نیست.")
        conn.execute(
            "UPDATE gateways SET approval_status='rejected',"
            "rejected_at=?,pending_credential_enc='',"
            "provisional_credential_enc='' WHERE id=?",
            (now, gateway_id))
        bump_gateway_config(conn, gateway_id, now)
        conn.commit()
        return redirect(req, "/reseller/nodes?msg=gateway_rejected")
    if action in ("enable", "disable"):
        conn.execute(
            "UPDATE gateways SET enabled=?,updated_at=? WHERE id=?",
            (1 if action == "enable" else 0, now, gateway_id))
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "gateway_" + action + "d",
                       "reseller=%s" % reseller["username"],
                       req.ip, now)
        conn.commit()
        return redirect(req, "/reseller/nodes?msg=gateway_%sd"
                        % action)
    if action == "revoke-join-code":
        conn.execute(
            "UPDATE gateway_join_codes SET revoked_at=? "
            "WHERE gateway_id=? AND used_at IS NULL AND "
            "revoked_at IS NULL", (now, gateway_id))
        conn.commit()
        return redirect(
            req, "/reseller/nodes?msg=gateway_join_code_revoked")
    if action == "revoke-credential":
        conn.execute(
            "UPDATE gateways SET credential_hash='',"
            "prev_credential_hash='',provisional_credential_hash='',"
            "provisional_credential_enc='',pending_credential_enc='',"
            "approval_status='awaiting_join',updated_at=? WHERE id=?",
            (now, gateway_id))
        bump_gateway_config(conn, gateway_id, now)
        conn.commit()
        return redirect(
            req, "/reseller/nodes?msg=gateway_credential_revoked")
    return _reseller_nodes_error(
        req, reseller, "Invalid action." if en else "عملیات نامعتبر.",
        status=404)


def handle_reseller_logical_create(app, req, conn, reseller):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    gateway = _own_gateway_or_none(
        conn, reseller, (req.form.get("gateway_id") or "").strip())
    if gateway is None:
        return _reseller_nodes_error(
            req, reseller, "Node not found." if en else
            "نود پیدا نشد.", status=404)
    name = (req.form.get("name") or "").strip()[:80]
    plan = normalize_plan(req.form.get("plan") or "gaming")
    if not name or plan not in reseller_allowed_plans(reseller):
        return _reseller_nodes_error(
            req, reseller, "Name/plan is not valid." if en else
            "نام یا پلن معتبر نیست.")
    now = app.now()
    tenant = "rs-%s-%s" % (
        re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40]
        or "node", secrets.token_hex(3))
    conn.execute(
        "INSERT INTO nodes(id,gateway_id,tenant_id,name,plan,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        (str(uuid.uuid4()), gateway["id"], tenant, name, plan,
         now, now))
    conn.execute(
        "UPDATE gateways SET default_node_done=1 WHERE id=?",
        (gateway["id"],))
    bump_gateway_config(conn, gateway["id"], now)
    conn.commit()
    return redirect(req, "/reseller/nodes?msg=node_saved")


def handle_reseller_logical_action(app, req, conn, reseller,
                                   node_id, action):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    node = get_logical_node(conn, node_id)
    gateway = get_gateway(conn, node["gateway_id"]) if node else None
    if node is None or gateway is None or \
            gateway["owner_reseller_id"] != reseller["id"]:
        return _reseller_nodes_error(
            req, reseller, "Node not found." if en else
            "نود پیدا نشد.", status=404)
    if action not in ("enable", "disable"):
        return _reseller_nodes_error(
            req, reseller, "Invalid action." if en else
            "عملیات نامعتبر.", status=404)
    now = app.now()
    conn.execute("UPDATE nodes SET enabled=?,updated_at=? WHERE id=?",
                 (1 if action == "enable" else 0, now, node_id))
    bump_gateway_config(conn, gateway["id"], now)
    conn.commit()
    return redirect(req, "/reseller/nodes?msg=node_%sd" % action)


def handle_reseller_dashboard(app, req, conn, reseller):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    now = app.now()
    stats = reseller_stats(conn, reseller["id"])
    allowed_ids = reseller_allowed_node_ids(conn, reseller["id"])
    node_cards = []
    for node_id in allowed_ids:
        node = get_logical_node(conn, node_id)
        if node is None:
            continue
        gateway = get_gateway(conn, node["gateway_id"])
        online = gateway and gateway_online(gateway, now) and \
            gateway["approval_status"] == "approved"
        node_cards.append(
            '<div class="node-row"><b>%s</b> %s'
            '<span class="sub">%s · %s</span></div>'
            % (esc(node["name"]),
               '<span class="badge b-active">%s</span>'
               % ("Online" if en else "آنلاین") if online else
               '<span class="badge b-expired">%s</span>'
               % ("Offline" if en else "آفلاین"),
               esc(gateway["name"] if gateway else "—"),
               esc(plan_label(node["plan"], lang))))

    def stat(label, value):
        return ('<div class="stat"><div class="label">%s</div>'
                '<div class="value">%s</div></div>' % (esc(label), value))

    wallet, wallet_active = reseller_wallet_state(
        conn, reseller, now)
    conn.commit()
    users_cap = "%d / %s" % (
        stats["users"],
        reseller["max_users"]
        if wallet["billing_mode"] != "payg" and
        reseller["max_users"] else "∞")
    traffic_cap = "%s / %s" % (
        human_bytes(stats["allocated"]),
        human_bytes(reseller["traffic_cap_bytes"])
        if reseller["traffic_cap_bytes"] else "∞")
    _prices = payg_prices(conn)
    _login_url = reseller_login_url(app, conn)
    delivery_card = (
        '<div class="card"><h2>%s</h2>'
        '<p class="muted">%s</p>'
        '<p>%s: <b dir="ltr">%s</b><br>%s: '
        '<span dir="ltr">%s</span><br>%s: <b dir="ltr">%s</b><br>'
        '%s: ••••••••••<br>%s: <b>%s</b><br>%s: %s<br>'
        '%s: %s</p>'
        '<p><a class="btn" href="%s">%s</a> '
        '<button class="btn ghost" type="button" '
        'onclick="navigator.clipboard&&navigator.clipboard.'
        'writeText(this.dataset.info)" data-info="%s">%s</button></p>'
        '<p class="muted">%s</p></div>' % (
            "👑 Your panel is ready" if en else
            "👑 پنل شما آماده است",
            "Your reseller panel login details" if en else
            "اطلاعات ورود پنل نمایندگی شما",
            "Panel name" if en else "نام پنل",
            esc(reseller["username"]),
            "Login" if en else "آدرس ورود", esc(_login_url),
            "Username" if en else "نام کاربری",
            esc(reseller["username"]),
            "Password" if en else "رمز عبور",
            "Panel wallet" if en else "موجودی کیف پول پنل",
            esc(fmt_micro(wallet["balance_micro"]) +
                (" Toman" if en else " تومان")),
            "Status" if en else "وضعیت",
            "✅ Active" if wallet_active and en else
            "✅ فعال" if wallet_active else
            "⛔ Stopped" if en else "⛔ متوقف",
            "Minimum charge" if en else "حداقل شارژ",
            esc("{:,}".format(_prices["min_charge"]) +
                (" Toman" if en else " تومان")),
            esc(_login_url),
            "Open panel" if en else "ورود به پنل",
            esc("Panel: %s\nLogin: %s\nUsername: %s" % (
                reseller["username"], _login_url,
                reseller["username"])),
            "📋 Copy login details" if en else
            "📋 کپی اطلاعات ورود",
            "Next: log in, change the password, keep the panel "
            "wallet charged, then set up your sales bot." if en
            else "قدم بعدی: وارد پنل شوید و رمز را عوض کنید؛ "
            "کیف پول پنل را شارژ نگه دارید تا کاربران فعال "
            "بمانند؛ ربات فروش و پلن‌ها را از داخل پنل تنظیم "
            "کنید. رمز عبور فقط هنگام تحویل یا بازنشانی نشان "
            "داده می‌شود."))
    body = (
        delivery_card
        + '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div>'
        '<a class="btn" href="/reseller/users">%s</a></div>'
        % ("Dashboard" if en else "داشبورد",
           esc(reseller["brand_name"] or reseller["username"]),
           "My users" if en else "کاربران من")
        + '<div class="stats">%s%s%s%s</div>'
        % (stat("Users (used / cap)" if en else "کاربر (مصرف/سقف)",
                esc(users_cap)),
           stat("Traffic allocated / cap" if en else
                "حجم تخصیص‌یافته / سقف", esc(traffic_cap)),
           stat("Usage" if en else "مصرف واقعی",
                esc(human_bytes(stats["usage"]))),
           stat("Panel wallet" if en else "کیف پول پنل",
                esc(fmt_micro(wallet["balance_micro"]) +
                    (" تومان" if not en else " Toman"))
                if wallet["billing_mode"] != "legacy" else
                (esc(fmt_ts(reseller["expires_at"]))
                 if reseller["expires_at"] else "—")))
        + '<h2>%s</h2>' % (
            ("My own node" if en else "نود خودم")
            if reseller_node_mode(reseller) == "own" else
            ("Master nodes I may use" if en else
             "نودهای مستری که می‌توانم استفاده کنم"))
        + ('<div class="card"><div class="node-list">%s</div></div>'
           % "".join(node_cards) if node_cards else "") + ("" if node_cards else
           '<div class="card"><div class="empty">%s</div></div>' % (
               ("No node connected yet. Open «My node» to connect "
                "your server." if en else
                "هنوز نودی وصل نشده است. از بخش «نود من» سرورتان را "
                "وصل کنید.")
               if reseller_node_mode(reseller) == "own" else
               ("No node assigned yet; ask the admin." if en else
                "هنوز نودی اختصاص داده نشده؛ از مدیر بخواهید."))))
    return respond(req, 200, reseller_page(
        req, reseller, "Dashboard" if en else "داشبورد", body,
        csrf=req.csrf_token()))


def _reseller_user_error(req, reseller, message, status=400):
    lang = getattr(req, "lang", "en")
    body = (alert_html("err", message)
            + '<p><a href="/reseller/users">%s</a></p>'
            % ("Back to my users" if lang == "en" else
               "بازگشت به کاربران من"))
    return respond(req, status, reseller_page(
        req, reseller, "Users" if lang == "en" else "کاربران", body,
        csrf=req.csrf_token()))


def _reseller_check_user_values(app, conn, reseller, node_id, values,
                                existing_user_id=None):
    """Caps/isolation for a reseller-created/edited user."""
    lang = "en"
    if node_id not in reseller_allowed_node_ids(conn, reseller["id"]):
        # Mode changes grandfather existing users on their old node;
        # creating/moving to a non-allowed node stays blocked.
        grandfathered = False
        if existing_user_id:
            old_user = get_node_user(conn, existing_user_id)
            grandfathered = bool(
                old_user and old_user["reseller_id"] == reseller["id"]
                and old_user["node_id"] == node_id)
        if not grandfathered:
            return "This node is not assigned to you."
    values["plan"] = normalize_plan(values.get("plan")) or "gaming"
    if values["plan"] not in reseller_allowed_plans(reseller):
        grandfathered = False
        if existing_user_id:
            old_user = get_node_user(conn, existing_user_id)
            grandfathered = bool(
                old_user and old_user["reseller_id"] == reseller["id"]
                and normalize_plan(old_user["plan"]) == values["plan"])
            if grandfathered and old_user["expires_at"] and (
                    not values["expires_at"] or
                    int(values["expires_at"]) >
                    int(old_user["expires_at"])):
                return ("This plan is no longer allowed; renewal "
                        "with it is blocked.")
        if not grandfathered:
            return "This plan is not allowed for you."
    # Device/IP count per panel user: 1..5, enforced server-side.
    try:
        clients = int(values.get("max_clients") or 0)
    except (TypeError, ValueError):
        clients = 0
    if clients < 1 or clients > 5:
        return "تعداد دستگاه هر کاربر باید بین ۱ تا ۵ باشد."
    wallet, service_active = reseller_wallet_state(
        conn, reseller, app.now() if app is not None
        else int(time.time()))
    mode = wallet["billing_mode"] if wallet else "legacy"
    if existing_user_id is None and not service_active:
        return ("موجودی کیف پول پنل تمام شده است؛ اول کیف پول "
                "پنل را شارژ کنید.")
    stats = reseller_stats(conn, reseller["id"])
    if mode != "payg" and existing_user_id is None and \
            reseller["max_users"] \
            and stats["users"] >= int(reseller["max_users"]):
        return "Your user cap is reached."
    if mode == "legacy" and reseller["traffic_cap_bytes"]:
        allocated = stats["allocated"]
        if existing_user_id:
            old = get_node_user(conn, existing_user_id)
            if old:
                allocated -= int(old["traffic_cap_bytes"] or 0)
        if not values["traffic_cap_bytes"]:
            return ("Set a traffic cap for the user; your reseller "
                    "cap is limited.")
        if allocated + values["traffic_cap_bytes"] > \
                int(reseller["traffic_cap_bytes"]):
            return "Your traffic cap would be exceeded."
    if mode == "legacy" and reseller["expires_at"]:
        cap_expiry = int(reseller["expires_at"])
        if not values["expires_at"] or values["expires_at"] > cap_expiry:
            values["expires_at"] = cap_expiry
    return None


def handle_reseller_users(app, req, conn, reseller):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    now = app.now()
    csrf = req.csrf_token()
    users = conn.execute(
        "SELECT u.*, n.name AS node_name, n.tenant_id "
        "FROM node_users u JOIN nodes n ON n.id=u.node_id "
        "WHERE u.reseller_id=? ORDER BY u.rowid",
        (reseller["id"],)).fetchall()
    allowed_ids = reseller_allowed_node_ids(conn, reseller["id"])
    node_options = []
    for node_id in allowed_ids:
        node = get_logical_node(conn, node_id)
        if node is not None:
            node_options.append(
                '<option value="%s">%s (%s)</option>'
                % (esc(node["id"]), esc(node["name"]),
                   esc(node["tenant_id"])))
    rows = []
    modals = []
    for user in users:
        uid = esc(user["id"])
        status = user_status_key(user, now)
        labels = {"active": ("Active" if en else "فعال", "b-active"),
                  "disabled": ("Disabled" if en else "غیرفعال",
                               "b-disabled"),
                  "expired": ("Expired" if en else "منقضی", "b-expired")}
        slabel, scss = labels[status]
        menu = ['<button class="menu-item" type="button" '
                'data-open="edit-user-%s">%s</button>'
                % (uid, "Edit / renew" if en else "ویرایش / تمدید"),
                menu_link("/sub/%s" % esc(
                    ensure_user_sub_token(app, conn, user)),
                    "Subscription page" if en else "صفحهٔ اشتراک"),
                menu_action(
                    csrf, "/reseller/users/%s/extend" % uid,
                    "Extend 30 days" if en else "تمدید ۳۰ روزه")]
        if user["enabled"]:
            menu.append(menu_action(
                csrf, "/reseller/users/%s/disable" % uid,
                "Disable" if en else "غیرفعال‌کردن"))
        else:
            menu.append(menu_action(
                csrf, "/reseller/users/%s/enable" % uid,
                "Enable" if en else "فعال‌کردن"))
        menu.append("")
        menu.append(menu_action(
            csrf, "/reseller/users/%s/delete" % uid,
            "Delete" if en else "حذف", danger=True,
            confirm=("Delete this user?" if en else
                     "این کاربر حذف شود؟"),
            confirm_ok="Delete" if en else "حذف"))
        rows.append(
            '<tr><td data-label="%s"><b>%s</b>'
            '<span class="sub">%s</span></td>'
            '<td data-label="%s">%s<span class="sub mono">%s</span></td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s"><span class="mono">%s</span></td>'
            '<td data-label="%s" class="usage-cell">'
            '<span class="mono">%s / %s</span></td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s"><span class="badge %s">%s</span></td>'
            '<td class="actions-cell">%s</td></tr>'
            % ("User / customer" if en else "کاربر / مشتری",
               esc(user["username"]), esc(user["customer"] or "—"),
               "Node" if en else "نود", esc(user["node_name"]),
               esc(user["tenant_id"]),
               "Plan" if en else "پلن",
               esc(plan_label(user["plan"], lang)),
               "Registered IP" if en else "IP ثبت‌شده",
               esc(registered_ip_summary(user, lang)),
               "Usage / cap" if en else "مصرف / سقف",
               esc(human_bytes(user["usage_bytes"])),
               esc(human_bytes(user["traffic_cap_bytes"])
                   if user["traffic_cap_bytes"] else "∞"),
               "Expiry" if en else "انقضا",
               esc(fmt_ts(user["expires_at"]))
               if user["expires_at"] else "—",
               "Status" if en else "وضعیت", scss, slabel,
               dots_menu(menu)))
        cap_gb = (user["traffic_cap_bytes"] or 0) / float(1024 ** 3)
        expires_value = ""
        if user["expires_at"]:
            expires_value = datetime.fromtimestamp(
                int(user["expires_at"]), TEHRAN).strftime("%Y-%m-%dT%H:%M")
        modals.append(modal(
            "edit-user-%s" % uid,
            "Edit user" if en else "ویرایش کاربر",
            '<form method="post" action="/reseller/users/%s/edit">'
            '%s%s%s<div class="form-foot">'
            '<button class="btn ghost" type="button" data-close>%s'
            '</button><button class="btn" type="submit">%s</button>'
            '</div></form>'
            % (uid, csrf_field(csrf),
               _user_form_fields(lang, {
                   "customer": user["customer"],
                   "username": user["username"], "plan": user["plan"],
                   "registered_ip": user["registered_ip"],
                   "traffic_cap_gb": ("%g" % cap_gb) if cap_gb else "0",
                   "max_clients": user["max_clients"] or 0,
                   "expires_at_input": expires_value,
                   "download_enabled": (
                       1 if user_download_enabled(user) else 0),
                   "note": user["note"],
                   "traffic_reset_cycle": user["traffic_reset_cycle"],
                   "custom_policies": (
                       user["custom_policies"]
                       if "custom_policies" in user.keys() else ""),
                   "reset_usage_action":
                       "/reseller/users/%s/reset-usage" % uid},
                   max_clients_cap=5),
               _reg_password_note(app, conn, user, lang,
                   "/reseller/users/%s/regen-reg-password" % uid),
               "Cancel" if en else "لغو", "Save" if en else "ذخیره"),
            lang=lang))
    node_select, has_usable = _node_select_html(
        conn, lang, now, node_ids=allowed_ids)
    add_modal = modal(
        "add-user-modal", "Add user" if en else "افزودن کاربر",
        '<form method="post" action="/reseller/users/new">%s%s%s'
        '<div class="form-foot">'
        '<button class="btn ghost" type="button" data-close>%s</button>'
        '<button class="btn" type="submit"%s>%s</button></div></form>'
        % (csrf_field(csrf), node_select,
           _user_form_fields(
               lang,
               {"plan": (reseller_allowed_plans(reseller) or [""])[0]},
               allowed_plans=reseller_allowed_plans(reseller),
               max_clients_cap=5),
           "Cancel" if en else "لغو",
           "" if has_usable and reseller_allowed_plans(reseller)
           else " disabled",
           "Add user" if en else "افزودن کاربر"),
        lang=lang)
    msg = req.query.get("msg", "")
    body = (
        (alert_html("ok", msg_text(req, msg)) if msg in MSG_FA else "")
        + _created_user_delivery(
            app, conn, req, lang, users, "/reseller/users")
        + '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div>'
        '<button class="btn" type="button" '
        'data-open="add-user-modal">+ %s</button></div>'
        % ("My users" if en else "کاربران من",
           ("Only your own users, on your allowed nodes and plans, "
            "within your caps." if en else
            "فقط کاربران خودتان، روی نودها و پلن‌های مجاز و در سقف "
            "خودتان."),
           "Add user" if en else "افزودن کاربر")
        + '<div class="card">%s</div>'
        % (('<div class="table-wrap">'
            '<table class="responsive node-table"><thead><tr>'
            '<th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th>'
            '<th>%s</th><th>%s</th><th></th></tr></thead>'
            '<tbody>%s</tbody></table></div>'
            % ("User / customer" if en else "کاربر / مشتری",
               "Node" if en else "نود", "Plan" if en else "پلن",
               "Registered IP" if en else "IP ثبت‌شده",
               "Usage / cap" if en else "مصرف / سقف",
               "Expiry" if en else "انقضا",
               "Status" if en else "وضعیت", "".join(rows)))
           if rows else
           '<div class="empty">%s</div>' % (
               "No user yet." if en else "هنوز کاربری نیست."))
        + add_modal + "".join(modals))
    return respond(req, 200, reseller_page(
        req, reseller, "Users" if en else "کاربران", body, csrf=csrf))


def handle_reseller_user_create(app, req, conn, reseller):
    node_id = (req.form.get("node_id") or "").strip()
    node = get_logical_node(conn, node_id)
    if node is None:
        return _reseller_user_error(req, reseller, "Node not found.",
                                   status=404)
    values, error = parse_node_user_form(req)
    if error:
        return _reseller_user_error(req, reseller, error)
    error = _reseller_check_user_values(app, conn, reseller, node_id,
                                        values)
    if error:
        return _reseller_user_error(req, reseller, error)
    now = app.now()
    new_user_id = str(uuid.uuid4())
    try:
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,plan,"
            "registered_ip,traffic_cap_bytes,max_clients,expires_at,"
            "download_enabled,custom_policies,note,"
            "traffic_reset_cycle,reseller_id,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (new_user_id, node_id, values["customer"],
             values["username"], values["plan"],
             values["registered_ip"], values["traffic_cap_bytes"],
             values["max_clients"], values["expires_at"],
             values["download_enabled"], values["custom_policies"],
             values["note"], values["traffic_reset_cycle"],
             reseller["id"], now, now))
    except sqlite3.IntegrityError:
        conn.rollback()
        return _reseller_user_error(
            req, reseller,
            "This username already exists on the logical node.")
    track_reseller_user_billing(
        conn, new_user_id, reseller["id"], now)
    bump_gateway_config(conn, node["gateway_id"], now)
    log_node_event(conn, node["gateway_id"], "user_assigned",
                   "reseller=%s tenant=%s username=%s" % (
                       reseller["username"], node["tenant_id"],
                       values["username"]),
                   req.ip, now, node_id=node_id)
    conn.commit()
    return redirect(
        req, "/reseller/users?msg=user_saved&created=%s" % new_user_id)


def handle_reseller_user_action(app, req, conn, reseller, user_id,
                                action):
    en = getattr(req, "lang", "en") == "en"
    user = get_node_user(conn, user_id)
    # Isolation: another reseller's (or the admin's) user is invisible.
    if user is None or user["reseller_id"] != reseller["id"]:
        return _reseller_user_error(req, reseller, "User not found.",
                                    status=404)
    node = get_logical_node(conn, user["node_id"])
    gateway_id = node["gateway_id"] if node else ""
    now = app.now()
    if action == "edit":
        values, error = parse_node_user_form(
            req, existing_registered_ip=user["registered_ip"],
            existing_download_enabled=(
                1 if user_download_enabled(user) else 0),
            existing_custom_policies=(
                user["custom_policies"]
                if "custom_policies" in user.keys() else ""))
        if error:
            return _reseller_user_error(req, reseller, error)
        error = _reseller_check_user_values(
            app, conn, reseller, user["node_id"], values,
            existing_user_id=user_id)
        if error:
            return _reseller_user_error(req, reseller, error)
        settle_reseller_billing(conn, reseller["id"], now)
        try:
            conn.execute(
                "UPDATE node_users SET customer=?,username=?,plan=?,"
                "registered_ip=?,traffic_cap_bytes=?,max_clients=?,"
                "expires_at=?,download_enabled=?,custom_policies=?,"
                "note=?,traffic_reset_cycle=?,updated_at=? "
                "WHERE id=? AND reseller_id=?",
                (values["customer"], values["username"], values["plan"],
                 values["registered_ip"], values["traffic_cap_bytes"],
                 values["max_clients"], values["expires_at"],
                 values["download_enabled"],
                 values["custom_policies"], values["note"],
                 values["traffic_reset_cycle"], now,
                 user_id, reseller["id"]))
        except sqlite3.IntegrityError:
            conn.rollback()
            return _reseller_user_error(
                req, reseller,
                "This username already exists on the logical node.")
        bump_gateway_config(conn, gateway_id, now)
        conn.commit()
        return redirect(req, "/reseller/users?msg=user_saved")
    if action == "reset-usage":
        conn.execute(
            "UPDATE node_users SET usage_bytes=0,usage_reset_at=?,"
            "updated_at=? WHERE id=? AND reseller_id=?",
            (now, now, user_id, reseller["id"]))
        bump_gateway_config(conn, gateway_id, now)
        conn.commit()
        return redirect(req, "/reseller/users?msg=usage_reset")
    if action == "regen-reg-password":
        regenerate_user_reg_password(app, conn, user)
        return redirect(req, "/reseller/users?msg=user_saved&created=%s"
                        % user_id)
    if action == "extend":
        if (normalize_plan(user["plan"]) or "gaming") not in \
                reseller_allowed_plans(reseller):
            return _reseller_user_error(
                req, reseller,
                "This plan is no longer allowed; renewal with it "
                "is blocked." if en else
                "این پلن دیگر مجاز نیست و تمدید با آن ممکن نیست.")
        base = max(now, int(user["expires_at"] or now))
        new_expiry = base + 30 * 86400
        _w = get_reseller_wallet(conn, reseller["id"])
        if reseller["expires_at"] and \
                (_w is None or _w["billing_mode"] == "legacy"):
            new_expiry = min(new_expiry, int(reseller["expires_at"]))
        settle_reseller_billing(conn, reseller["id"], now)
        conn.execute("UPDATE node_users SET expires_at=?,enabled=1,"
                     "updated_at=? WHERE id=? AND reseller_id=?",
                     (new_expiry, now, user_id, reseller["id"]))
        bump_gateway_config(conn, gateway_id, now)
        conn.commit()
        return redirect(req, "/reseller/users?msg=user_saved")
    if action in ("enable", "disable"):
        settle_reseller_billing(conn, reseller["id"], now)
        conn.execute("UPDATE node_users SET enabled=?,updated_at=? "
                     "WHERE id=? AND reseller_id=?",
                     (1 if action == "enable" else 0, now, user_id,
                      reseller["id"]))
        bump_gateway_config(conn, gateway_id, now)
        conn.commit()
        return redirect(req, "/reseller/users?msg=user_%sd" % action)
    if action == "delete":
        end_reseller_user_billing(conn, user_id, now)
        conn.execute("DELETE FROM node_users WHERE id=? "
                     "AND reseller_id=?", (user_id, reseller["id"]))
        bump_gateway_config(conn, gateway_id, now)
        log_node_event(conn, gateway_id, "user_deleted",
                       "reseller=%s username=%s" % (
                           reseller["username"], user["username"]),
                       req.ip, now, node_id=user["node_id"])
        conn.commit()
        return redirect(req, "/reseller/users?msg=user_deleted")
    return _reseller_user_error(req, reseller, "Invalid action.",
                                status=404)


def _apply_sub_domain(app, req, conn, reseller, domain_raw):
    """Validate + store a reseller custom domain. Returns error/None."""
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    domain = (domain_raw or "").strip().lower().rstrip(".")
    if domain == (reseller["sub_domain"] or ""):
        return None
    if not domain:
        conn.execute(
            "UPDATE resellers SET sub_domain=NULL,"
            "sub_domain_status='none',sub_domain_token='',"
            "sub_tls_status='manual' WHERE id=?", (reseller["id"],))
        return None
    if not valid_domain(domain) or "." not in domain:
        return ("Subscription domain is not valid." if en else
                "دامنهٔ اشتراک معتبر نیست.")
    if domain in admin_domains(app) or domain == connect_domain(app) or \
            domain == reseller_domain(app, conn) or \
            domain.endswith("." + "example.com"):
        return ("This domain cannot be used as a subscription domain."
                if en else "این دامنه برای اشتراک قابل استفاده نیست.")
    other = conn.execute(
        "SELECT id FROM resellers WHERE sub_domain=? AND id<>?",
        (domain, reseller["id"])).fetchone()
    if other is not None:
        return ("This domain is already claimed by another reseller."
                if en else "این دامنه قبلاً توسط نمایندهٔ دیگری "
                "ثبت شده است.")
    token = "rmd-verify-" + secrets.token_urlsafe(18)
    conn.execute(
        "UPDATE resellers SET sub_domain=?,sub_domain_status='pending',"
        "sub_domain_token=?,sub_domain_checked_at=NULL,"
        "sub_tls_status='manual' WHERE id=?",
        (domain, token, reseller["id"]))
    return None


def _domain_detail(reseller):
    try:
        detail = json.loads(reseller["sub_domain_detail"] or "{}")
    except Exception:
        detail = {}
    return detail if isinstance(detail, dict) else {}


def domain_status_label(reseller, lang):
    """Honest connection state: waiting / connected / no SSL."""
    en = lang == "en"
    if not reseller["sub_domain"]:
        return "No domain set" if en else "دامنه‌ای تنظیم نشده"
    status = reseller["sub_domain_status"]
    tls = reseller["sub_tls_status"]
    if status == "verified" and tls == "active":
        return "Connected (HTTPS active)" if en else \
            "متصل است (HTTPS فعال)"
    if status == "verified":
        return "Ownership verified, no SSL yet" if en else \
            "مالکیت تأیید شده، SSL ندارد"
    if status == "failed":
        return "Check failed — records not found yet" if en else \
            "بررسی ناموفق — رکوردها هنوز دیده نمی‌شوند"
    return "Waiting for connection" if en else "منتظر اتصال"


def _copy_row(label, value, lang):
    return ('<div class="grid2" style="align-items:end">'
            '<div><label>%s</label>'
            '<input type="text" dir="ltr" readonly value="%s"></div>'
            '<div><button class="btn ghost small" type="button" '
            'data-copy="%s">%s</button></div></div>'
            % (esc(label), esc(value), esc(value),
               "Copy" if lang == "en" else "کپی"))


def domain_guide_html(app, conn, reseller, lang, csrf, check_action):
    """Real step-by-step connection guide for the subscription domain.

    Architecture: the domain must reach this same app (Host header
    routing), so the reseller adds a CNAME to the panel domain plus a
    TXT ownership record, points the domain at the same hosting
    account/document root, and enables SSL there. Shared hosting
    cannot issue that certificate from inside this panel, so the
    guide says so plainly instead of pretending it is automatic.
    """
    en = lang == "en"
    domain = reseller["sub_domain"] or ""
    if not domain:
        return ('<p class="muted small">%s</p>' % (
            "Enter a domain above and save; the exact DNS records "
            "to add will appear here." if en else
            "دامنه را بالا وارد و ذخیره کنید؛ رکوردهای دقیق DNS "
            "همین‌جا نمایش داده می‌شوند."))
    detail = _domain_detail(reseller)
    target = panel_domain(app)
    missing_target = "" if target else (
        '<p class="muted small">%s</p>' % (
            "The panel domain is not configured yet, so the CNAME "
            "target cannot be shown. Ask the panel admin to set the "
            "real panel domain first." if en else
            "دامنه واقعی پنل هنوز تنظیم نشده است، پس مقدار CNAME "
            "قابل نمایش نیست. اول از مدیر پنل بخواهید دامنه واقعی "
            "پنل را تنظیم کند."))
    checks = ""
    if detail:
        def mark(ok):
            return "✅" if ok else "❌"
        checks = (
            '<div class="card" style="margin:12px 0"><h3>%s</h3>'
            '<p>%s %s<br>%s %s<br>%s %s</p>%s</div>'
            % ("Last connection check" if en else "آخرین بررسی اتصال",
               mark(detail.get("txt")),
               "Ownership TXT record" if en else "رکورد مالکیت TXT",
               mark(detail.get("dns")),
               "Domain resolves to this panel" if en else
               "دامنه به این پنل می‌رسد (رزولوشن)",
               mark(detail.get("tls")),
               "HTTPS / SSL answers" if en else "HTTPS و SSL پاسخ می‌دهد",
               ('<p class="muted small">%s</p>' % esc(
                   detail.get("hint_fa" if not en else "hint_en", "")))
               if detail.get("hint_fa") or detail.get("hint_en")
               else ""))
    steps = [
        ("Open the DNS settings where this domain is managed now "
         "(registrar, Cloudflare or hosting). Do NOT change the "
         "nameservers — only add the two records below. Only if "
         "this is a brand-new domain with no DNS at all, first set "
         "its nameservers to your DNS provider (e.g. Cloudflare), "
         "then add the records there." if en else
         "تنظیمات DNS را همان‌جایی باز کنید که الان دامنه مدیریت "
         "می‌شود (ثبت‌کننده، Cloudflare یا هاست). نیم‌سرورها را عوض "
         "نکنید؛ فقط دو رکورد زیر را اضافه کنید. فقط اگر دامنه تازه "
         "است و اصلاً DNS ندارد، اول نیم‌سرورش را روی ارائه‌دهندهٔ "
         "DNS (مثل Cloudflare) بگذارید و بعد رکوردها را آنجا اضافه "
         "کنید."),
        ("Add the CNAME and TXT records exactly as shown. TTL: "
         "300 seconds (or Auto). On Cloudflare the cloud must be "
         "GREY (DNS only), not orange/proxied, so the panel sees "
         "your real domain." if en else
         "رکورد CNAME و TXT را دقیقاً مثل زیر اضافه کنید. TTL را "
         "۳۰۰ ثانیه (یا Auto) بگذارید. در Cloudflare ابر باید "
         "خاکستری باشد (DNS only)، نه نارنجی، تا پنل دامنهٔ واقعی "
         "شما را ببیند."),
        ("In the hosting account (cPanel), add this domain as an "
         "Alias/Addon domain pointing at the SAME document root "
         "as the panel, then run AutoSSL for it. On shared hosting "
         "this panel cannot create that certificate by itself — "
         "until AutoSSL succeeds the domain has no SSL and "
         "subscription links keep working on the main domain."
         if en else
         "در هاست (cPanel) این دامنه را به‌صورت Alias/Addon با "
         "همان ریشهٔ سند پنل اضافه کنید و AutoSSL را برایش اجرا "
         "کنید. روی هاست اشتراکی این پنل خودش نمی‌تواند گواهی "
         "بسازد؛ تا وقتی AutoSSL موفق نشده دامنه SSL ندارد و "
         "لینک‌های اشتراک روی دامنهٔ اصلی کار می‌کنند."),
        ("Wait a few minutes for DNS, then press Check connection. "
         "All three items must be green." if en else
         "چند دقیقه برای پخش DNS صبر کنید و بعد «بررسی اتصال» را "
         "بزنید. هر سه مورد باید سبز شوند."),
    ]
    return (
        '<p><b>%s:</b> %s</p>%s%s'
        '<ol>%s</ol>'
        '<h3>%s</h3>%s%s%s%s'
        '<h3>%s</h3>%s%s%s'
        '<form method="post" action="%s">%s'
        '<div class="form-foot"><button class="btn" type="submit">'
        '%s</button></div></form>'
        % ("Status" if en else "وضعیت",
           esc(domain_status_label(reseller, lang)), checks,
           missing_target,
           "".join("<li>%s</li>" % esc(step) for step in steps),
           "Record 1 — CNAME (points the domain at the panel)"
           if en else "رکورد ۱ — CNAME (دامنه را به پنل می‌رساند)",
           _copy_row("Type" if en else "نوع", "CNAME", lang),
           _copy_row("Name / Host", domain, lang),
           _copy_row("Target / Value" if en else "مقدار (Target)",
                     panel_domain(app) or "—", lang),
           _copy_row("TTL", "300", lang),
           "Record 2 — TXT (proves the domain is yours)" if en else
           "رکورد ۲ — TXT (مالکیت دامنه را ثابت می‌کند)",
           _copy_row("Type" if en else "نوع", "TXT", lang),
           _copy_row("Name / Host", "_rmd-verify." + domain, lang),
           _copy_row("Value" if en else "مقدار",
                     reseller["sub_domain_token"], lang),
           esc(check_action), csrf_field(csrf),
           "Check connection" if en else "بررسی اتصال"))


def run_domain_check(app, conn, reseller):
    """TXT ownership + resolution + HTTPS, stored as one detail blob.

    All lookups go to a fixed DoH endpoint with a validated hostname
    (no user-supplied URL is ever fetched: SSRF-safe), and the TLS
    probe refuses non-global IPs.
    """
    domain = reseller["sub_domain"]
    try:
        txt_ok = check_domain_txt(app, domain,
                                  reseller["sub_domain_token"])
    except Exception:
        txt_ok = False
    try:
        dns_ok, dns_hint = check_domain_dns(app, domain)
    except Exception:
        dns_ok, dns_hint = False, ""
    tls_ok = False
    if txt_ok:
        try:
            tls_ok = check_domain_tls(app, domain)
        except Exception:
            tls_ok = False
    if not txt_ok:
        hint_fa = ("رکورد TXT دیده نمی‌شود؛ Name و مقدار را دقیق "
                   "بررسی کنید و چند دقیقه برای پخش DNS صبر کنید.")
        hint_en = ("The TXT record is not visible yet; re-check "
                   "its name/value and wait for DNS propagation.")
    elif not dns_ok:
        hint_fa = ("مالکیت تأیید شد ولی دامنه هنوز به این پنل "
                   "نمی‌رسد؛ رکورد CNAME و ابر خاکستری Cloudflare "
                   "را بررسی کنید.")
        hint_en = ("Ownership is verified but the domain does not "
                   "reach this panel yet; check the CNAME record "
                   "and the grey Cloudflare cloud.")
    elif not tls_ok:
        hint_fa = ("دامنه به پنل می‌رسد ولی SSL ندارد؛ دامنه را "
                   "در cPanel با همان ریشهٔ سند اضافه و AutoSSL را "
                   "اجرا کنید.")
        hint_en = ("The domain reaches the panel but has no SSL; "
                   "add it in cPanel with the same document root "
                   "and run AutoSSL.")
    else:
        hint_fa = "همه‌چیز وصل است؛ لینک‌های اشتراک روی دامنهٔ شما کار می‌کنند."
        hint_en = "Everything is connected; subscription links work on your domain."
    detail = {"txt": bool(txt_ok), "dns": bool(dns_ok),
              "tls": bool(tls_ok), "hint_fa": hint_fa,
              "hint_en": hint_en, "dns_hint": dns_hint}
    conn.execute(
        "UPDATE resellers SET sub_domain_status=?,sub_tls_status=?,"
        "sub_domain_checked_at=?,sub_domain_detail=? WHERE id=?",
        ("verified" if txt_ok else "failed",
         "active" if tls_ok else "manual", app.now(),
         json.dumps(detail, ensure_ascii=False), reseller["id"]))
    return detail


def handle_reseller_domain_check(app, req, conn, reseller):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    if not reseller["sub_domain"]:
        return _reseller_user_error(
            req, reseller,
            "Set a subscription domain first." if en else
            "اول دامنهٔ اشتراک را تنظیم کنید.")
    if app.recent_failures(conn, "domain_check", req.ip, 3600) >= 10:
        return _reseller_user_error(
            req, reseller,
            "Too many domain checks; try again later." if en else
            "بررسی دامنه زیاد شده است؛ بعداً تلاش کنید.", status=429)
    detail = run_domain_check(app, conn, reseller)
    if not detail["txt"]:
        app.record_attempt(conn, "domain_check", req.ip, False)
    conn.commit()
    return redirect(req, "/reseller/settings?tab=domain&msg=domain_%s"
                    % ("verified" if detail["txt"] else "failed"))


RESELLER_SETTING_TABS = (
    ("profile", "Profile & brand", "پروفایل و برند"),
    ("theme", "Subscription theme", "تم صفحه اشتراک"),
    ("domain", "Subscription domain", "دامنه اشتراک"),
    ("bot", "Sales bot", "ربات فروش"),
    ("prices", "Prices & plans", "قیمت‌ها و پلن‌ها"),
    ("texts", "Bot texts", "متن‌های ربات"),
    ("security", "Security", "امنیت و رمز"),
    ("stats", "Usage & stats", "آمار و مصرف"),
)


def _settings_tabs_html(lang, active):
    # Faoxima pattern: no top tabs; sections are an accordion under
    # "Settings" in the sidebar.
    return ""


def _section_form(csrf, section, title, note, fields, lang,
                  save_label=None):
    en = lang == "en"
    return (
        '<div class="card"><h2>%s</h2><p class="muted small">%s</p>'
        '<form method="post" action="/reseller/settings">%s'
        '<input type="hidden" name="section" value="%s">%s'
        '<div class="form-foot"><button class="btn" type="submit">'
        '%s</button></div></form></div>'
        % (esc(title), esc(note), csrf_field(csrf), esc(section),
           fields, esc(save_label or ("Save" if en else "ذخیره"))))


def handle_reseller_settings(app, req, conn, reseller):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    csrf = req.csrf_token()
    if req.method == "POST":
        section = (req.form.get("section") or "").strip()
        # No section = legacy all-in-one form; treat as every field.
        def wanted(name):
            return not section or section == name
        brand = (req.form.get("brand_name") or "").strip()[:80] \
            if wanted("profile") else reseller["brand_name"]
        slogan = (req.form.get("sub_slogan") or "").strip()[:120] \
            if wanted("profile") else reseller["sub_slogan"]
        logo_data = (req.form.get("sub_logo_data") or "").strip() \
            if wanted("profile") else ""
        remove_logo = bool(req.form.get("sub_logo_remove")) \
            if wanted("profile") else False
        neon = normalize_neon_color(req.form.get("neon_color") or "") \
            if wanted("theme") else None
        mode = req.form.get("sub_theme_mode") or "dark"
        if mode not in ("dark", "light"):
            mode = "dark"
        if not wanted("theme"):
            mode = reseller["sub_theme_mode"]
        bg = normalize_neon_color(req.form.get("sub_bg_color") or "") \
            or "" if wanted("theme") else (reseller["sub_bg_color"]
                                           or "")
        domain_raw = req.form.get("sub_domain") or "" \
            if wanted("domain") else (reseller["sub_domain"] or "")
        bot_username = (req.form.get("bot_username") or "").strip() \
            if wanted("bot") else reseller["bot_username"]
        if bot_username and not re.match(r"^@?[A-Za-z0-9_]{3,64}$",
                                         bot_username):
            return _reseller_user_error(req, reseller,
                                        "Bot username is not valid.")
        if bot_username and not bot_username.startswith("@"):
            bot_username = "@" + bot_username
        bot_token = (req.form.get("bot_token") or "").strip() \
            if wanted("bot") else ""
        password = req.form.get("password") or "" \
            if wanted("security") else ""
        if password and len(password) < 8:
            return _reseller_user_error(
                req, reseller,
                "Password must be at least 8 characters." if en else
                "رمز باید حداقل ۸ نویسه باشد.")
        theme_changed = (
            brand != reseller["brand_name"]
            or slogan != reseller["sub_slogan"]
            or mode != reseller["sub_theme_mode"]
            or bg != (reseller["sub_bg_color"] or "")
            or bool(logo_data) or remove_logo
            or (domain_raw.strip().lower()
                != (reseller["sub_domain"] or "")))
        if reseller["sub_locked"] and theme_changed:
            return _reseller_user_error(
                req, reseller,
                "Your subscription theme and domain are locked by "
                "the admin." if en else
                "تم و دامنهٔ اشتراک شما توسط مدیر قفل شده است.")
        if logo_data:
            ok, error = validate_logo_data(logo_data)
            if not ok:
                return _reseller_user_error(req, reseller, error)
        if wanted("domain"):
            domain_error = _apply_sub_domain(
                app, req, conn, reseller, domain_raw)
            if domain_error:
                conn.rollback()
                return _reseller_user_error(req, reseller,
                                            domain_error)
        texts = {}
        if wanted("texts"):
            texts = {
                "bot_support": (req.form.get("support") or "")
                .strip()[:120],
                "bot_welcome": (req.form.get("welcome") or "")
                .strip()[:2000],
                "bot_rules": (req.form.get("rules") or "")
                .strip()[:8000],
                "bot_faq": (req.form.get("faq") or "")
                .strip()[:8000],
            }
        conn.execute(
            "UPDATE resellers SET brand_name=?,neon_color=?,"
            "sub_slogan=?,sub_theme_mode=?,sub_bg_color=?,"
            "sub_logo_data=?,bot_username=?,bot_token_enc=?,"
            "password_hash=?,bot_support=?,bot_welcome=?,"
            "bot_rules=?,bot_faq=?,updated_at=? WHERE id=?",
            (brand, neon or reseller["neon_color"], slogan, mode, bg,
             "" if remove_logo else
             (logo_data or reseller["sub_logo_data"]),
             bot_username,
             encrypt_secret(app, bot_token) if bot_token
             else reseller["bot_token_enc"],
             hash_password(password) if password
             else reseller["password_hash"],
             texts.get("bot_support", reseller["bot_support"]),
             texts.get("bot_welcome", reseller["bot_welcome"]),
             texts.get("bot_rules", reseller["bot_rules"]),
             texts.get("bot_faq", reseller["bot_faq"]),
             app.now(), reseller["id"]))
        conn.commit()
        if bot_token:
            _prev = decrypt_secret(app, reseller["bot_token_enc"]) \
                or "" if reseller["bot_token_enc"] else ""
            _sync_reseller_bot(
                app, conn, reseller["id"],
                _prev if _prev != bot_token else "")
            conn.commit()
        tab = section if section in dict(
            (k, k) for k, _, _ in RESELLER_SETTING_TABS) else "profile"
        return redirect(req, "/reseller/settings?tab=%s&msg="
                        "reseller_saved" % tab)
    tab = req.query.get("tab", "profile")
    if tab not in [k for k, _, _ in RESELLER_SETTING_TABS]:
        tab = "profile"
    msg = req.query.get("msg", "")
    neon_value = normalize_neon_color(reseller["neon_color"]) \
        or DEFAULT_NEON
    bg_value = normalize_neon_color(reseller["sub_bg_color"]) \
        or "#07090b"
    locked_note = (
        '<div class="alert warn">%s</div>' % (
            "Subscription theme and domain are locked by the admin."
            if en else "تم و دامنهٔ اشتراک توسط مدیر قفل شده است.")
        if reseller["sub_locked"] else "")
    content = ""
    if tab == "profile":
        content = _section_form(
            csrf, "profile",
            "Profile & brand" if en else "پروفایل و برند",
            "Name and logo your users see on the subscription page."
            if en else
            "نام و لوگویی که کاربران شما در صفحهٔ اشتراک می‌بینند.",
            '<label>%s</label>'
            '<input type="text" name="brand_name" id="f-brand" '
            'maxlength="80" value="%s">'
            '<label>%s</label>'
            '<input type="text" name="sub_slogan" id="f-slogan" '
            'maxlength="120" value="%s">'
            '<label>%s</label>'
            '<input type="file" accept="image/png,image/jpeg,'
            'image/webp" onchange="var f=this.files[0];if(!f)return;'
            'var r=new FileReader();r.onload=function(){'
            'document.getElementById(\'f-logo-data\').value=r.result;'
            '};r.readAsDataURL(f);">'
            '<input type="hidden" name="sub_logo_data" '
            'id="f-logo-data">'
            '<label class="check"><input type="checkbox" '
            'name="sub_logo_remove" value="1"><span>%s</span></label>'
            '<p class="muted small">%s: <span class="mono">%s</span></p>'
            % ("Brand name" if en else "نام برند",
               esc(reseller["brand_name"]),
               "Slogan" if en else "شعار", esc(reseller["sub_slogan"]),
               "Logo (PNG/JPEG/WebP, max 200 KB)" if en else
               "لوگو (PNG/JPEG/WebP، حداکثر ۲۰۰ کیلوبایت)",
               "Remove logo" if en else "حذف لوگو",
               "Sign-in username" if en else "نام کاربری ورود",
               esc(reseller["username"])), lang)
    elif tab == "theme":
        content = _section_form(
            csrf, "theme",
            "Subscription theme" if en else "تم صفحه اشتراک",
            "Colours and mode of your users' subscription page, "
            "with a live preview." if en else
            "رنگ و حالت صفحهٔ اشتراک کاربران شما، با پیش‌نمایش زنده.",
            '<div class="grid2">'
            '<div><label>%s</label>'
            '<input type="color" name="neon_color" id="f-neon" '
            'value="%s"></div>'
            '<div><label>%s</label>'
            '<input type="color" name="sub_bg_color" id="f-bg" '
            'value="%s"></div></div>'
            '<label>%s</label>'
            '<select name="sub_theme_mode" id="f-mode">'
            '<option value="dark"%s>%s</option>'
            '<option value="light"%s>%s</option></select>'
            '<div id="sub-preview" style="border:1px solid '
            'var(--line2);border-radius:16px;padding:20px;'
            'text-align:center;margin:14px 0">'
            '<img alt="" src="%s" style="width:56px;height:56px;'
            'object-fit:contain;margin:0 auto;%s">'
            '<div style="font-size:20px;font-weight:700">%s</div>'
            '<div class="muted">%s</div>'
            '<div class="muted small">%s</div></div>'
            '<p><a class="btn ghost small" href="/reseller/themes">'
            '%s</a></p>'
            '<script>(function(){'
            'function up(){var n=document.getElementById("f-neon"),'
            'g=document.getElementById("f-bg"),'
            'm=document.getElementById("f-mode"),'
            'p=document.getElementById("sub-preview");'
            'p.style.background=m.value==="light"?"#f4f7f5":g.value;'
            'p.style.color=m.value==="light"?"#12211b":"#e9f1ef";'
            'p.style.borderColor=n.value;}'
            '["f-neon","f-bg","f-mode"].forEach(function(id){'
            'var e=document.getElementById(id);'
            'e.addEventListener("input",up);'
            'e.addEventListener("change",up);});up();})();</script>'
            % ("Neon colour" if en else "رنگ نئون", esc(neon_value),
               "Background colour" if en else "رنگ پس‌زمینه",
               esc(bg_value),
               "Theme mode" if en else "حالت تم",
               " selected" if reseller["sub_theme_mode"] != "light"
               else "", "Dark" if en else "تیره",
               " selected" if reseller["sub_theme_mode"] == "light"
               else "", "Light" if en else "روشن",
               esc(reseller["sub_logo_data"]),
               "" if reseller["sub_logo_data"] else "display:none",
               esc(reseller["brand_name"] or "RMD PANEL"),
               esc(reseller["sub_slogan"]),
               "Live preview" if en else "پیش‌نمایش زنده",
               "Theme gallery & template import" if en else
               "گالری تم و وارد کردن تم صفحه اشتراک"), lang)
    elif tab == "domain":
        content = _section_form(
            csrf, "domain",
            "Subscription domain" if en else "دامنه اشتراک",
            "Your users' subscription links on your own domain. "
            "Links keep working on the main domain too." if en else
            "لینک اشتراک کاربران شما روی دامنهٔ خودتان؛ روی دامنهٔ "
            "اصلی هم کار می‌کند.",
            '<label>%s</label>'
            '<input type="text" name="sub_domain" dir="ltr" '
            'placeholder="sub.example.com" value="%s">'
            % ("Domain" if en else "دامنه",
               esc(reseller["sub_domain"] or "")), lang,
            save_label="Save domain" if en else "ذخیره دامنه")
        content += ('<div class="card"><h2>%s</h2>%s</div>' % (
            "Connect the domain" if en else "اتصال دامنه",
            domain_guide_html(app, conn, reseller, lang, csrf,
                              "/reseller/settings/check-domain")))
    elif tab == "bot":
        content = _section_form(
            csrf, "bot",
            "Sales bot" if en else "ربات فروش",
            "Your own Telegram bot identity. Card, trial and order "
            "management live in the Sales bot page." if en else
            "هویت ربات تلگرام شما؛ کارت، تست و مدیریت سفارش در "
            "صفحهٔ «ربات فروش» است.",
            '<label>%s</label>'
            '<input type="text" name="bot_username" dir="ltr" '
            'value="%s">'
            '<label>%s</label>'
            '<input type="password" name="bot_token" dir="ltr" '
            'autocomplete="off" placeholder="%s">'
            '<p class="muted small">%s: <b>%s</b>%s</p>'
            '<p><a class="btn ghost small" href="/reseller/sales">'
            '%s</a></p>'
            % ("Sales bot username" if en else "آیدی ربات فروش",
               esc(reseller["bot_username"]),
               "Sales bot token" if en else "توکن ربات فروش",
               "stored encrypted, never shown" if en else
               "رمزنگاری‌شده ذخیره می‌شود و نمایش داده نمی‌شود",
               "Connection" if en else "اتصال",
               esc(reseller["bot_webhook_status"] or "—"),
               (" · " + esc(reseller["bot_webhook_error"]))
               if reseller["bot_webhook_error"] else "",
               "Open sales bot page" if en else
               "بازکردن صفحهٔ ربات فروش"), lang)
    elif tab == "prices":
        offers = conn.execute(
            "SELECT * FROM sales_offers WHERE owner=? "
            "ORDER BY sort,created_at", (reseller["id"],)).fetchall()
        rows = "".join(
            '<tr><td data-label="%s">%s</td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s">%s</td></tr>'
            % ("Plan" if en else "پلن",
               esc(offer["title_en"] if en else offer["title_fa"]
                   or plan_label(offer["plan"], lang)),
               "Duration" if en else "مدت",
               esc("%d+%d" % (offer["duration_months"],
                              offer["duration_days"])),
               "Traffic" if en else "حجم",
               esc(human_bytes(offer["traffic_cap_bytes"])
                   if offer["traffic_cap_bytes"] else
                   ("unlimited" if en else "نامحدود")),
               "Price" if en else "قیمت",
               esc("{:,}".format(offer["price"])))
            for offer in offers)
        content = (
            '<div class="card"><h2>%s</h2>'
            '<p class="muted small">%s</p>%s'
            '<p><a class="btn" href="/reseller/sales">%s</a></p></div>'
            % ("Prices & plans" if en else "قیمت‌ها و پلن‌ها",
               "Plans your bot sells. Add, edit or disable them on "
               "the Sales bot page; payment is card-to-card with "
               "your approval." if en else
               "پلن‌هایی که ربات شما می‌فروشد؛ در صفحهٔ «ربات فروش» "
               "اضافه و ویرایششان کنید. پرداخت کارت‌به‌کارت با تأیید "
               "شماست.",
               ('<div class="table-wrap"><table class="responsive">'
                '<thead><tr><th>%s</th><th>%s</th><th>%s</th>'
                '<th>%s</th></tr></thead><tbody>%s</tbody></table>'
                '</div>' % (
                    "Plan" if en else "پلن",
                    "Duration (months+days)" if en else "مدت (ماه+روز)",
                    "Traffic" if en else "حجم",
                    "Price (Toman)" if en else "قیمت (تومان)", rows))
               if offers else
               '<div class="empty">%s</div>' % (
                   "No plan yet." if en else "هنوز پلنی ندارید."),
               "Manage prices & plans" if en else
               "مدیریت قیمت‌ها و پلن‌ها"))
    elif tab == "texts":
        content = _section_form(
            csrf, "texts",
            "Bot texts" if en else "متن‌های ربات",
            "Texts your buyers see in your sales bot." if en else
            "متن‌هایی که خریداران در ربات فروش شما می‌بینند.",
            '<label>%s</label>'
            '<input type="text" name="support" dir="ltr" value="%s">'
            '<label>%s</label><textarea name="welcome" rows="2">%s'
            '</textarea>'
            '<label>%s</label><textarea name="rules" rows="5">%s'
            '</textarea>'
            '<label>%s</label><textarea name="faq" rows="5">%s'
            '</textarea>'
            % ("Support" if en else "پشتیبانی",
               esc(reseller["bot_support"]),
               "Welcome text" if en else "متن خوش‌آمد",
               esc(reseller["bot_welcome"]),
               "Rules" if en else "قوانین",
               esc(reseller["bot_rules"]),
               "FAQ" if en else "سؤالات متداول",
               esc(reseller["bot_faq"])), lang)
    elif tab == "security":
        content = _section_form(
            csrf, "security",
            "Security" if en else "امنیت و رمز",
            "Your panel sign-in. You sign in only on the reseller "
            "domain." if en else
            "ورود شما به پنل؛ فقط از دامنهٔ نماینده‌ها وارد می‌شوید.",
            '<p class="muted small">%s: <span class="mono">%s</span>'
            '<br>%s: <span class="mono" dir="ltr">%s</span><br>'
            '%s: %s</p>'
            '<label>%s</label>'
            '<input type="password" name="password" dir="ltr" '
            'autocomplete="new-password" placeholder="%s">'
            % ("Username" if en else "نام کاربری",
               esc(reseller["username"]),
               "Sign-in address" if en else "آدرس ورود",
               esc(reseller_login_url(app, conn)),
               "Account expiry" if en else "انقضای حساب",
               esc(fmt_ts(reseller["expires_at"])
                   if reseller["expires_at"] else
                   ("unlimited" if en else "نامحدود")),
               "New password" if en else "رمز عبور جدید",
               "empty = unchanged" if en else "خالی = بدون تغییر"),
            lang, save_label="Save password" if en else "ذخیره رمز")
    else:  # stats
        users = conn.execute(
            "SELECT COUNT(*) AS c, COALESCE(SUM(usage_bytes),0) AS u,"
            " COALESCE(SUM(traffic_cap_bytes),0) AS cap "
            "FROM node_users WHERE reseller_id=?",
            (reseller["id"],)).fetchone()
        orders = conn.execute(
            "SELECT COUNT(*) AS c, "
            "SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS p, "
            "SUM(CASE WHEN status='approved' THEN price ELSE 0 END) "
            "AS revenue FROM sales_orders WHERE owner=?",
            (reseller["id"],)).fetchone()
        def stat(label, value):
            return ('<div class="stat"><div class="label">%s</div>'
                    '<div class="value">%s</div></div>'
                    % (esc(label), esc(value)))
        content = (
            '<div class="card"><h2>%s</h2>'
            '<p class="muted small">%s</p>'
            '<div class="stats">%s%s%s%s</div>'
            '<p class="muted small">%s: %s / %s · %s: %s</p></div>'
            % ("Usage & stats" if en else "آمار و مصرف",
               "Your users, traffic and sales at a glance." if en
               else "کاربران، مصرف و فروش شما در یک نگاه.",
               stat("Users" if en else "کاربران", users["c"]),
               stat("Traffic used" if en else "مصرف کاربران",
                    human_bytes(users["u"])),
               stat("Pending orders" if en else "سفارش در انتظار",
                    orders["p"] or 0),
               stat("Revenue (Toman)" if en else "درآمد (تومان)",
                    "{:,}".format(orders["revenue"] or 0)),
               "User cap" if en else "سقف کاربر", users["c"],
               reseller["max_users"] or
               ("unlimited" if en else "نامحدود"),
               "Traffic cap" if en else "سقف حجم",
               human_bytes(reseller["traffic_cap_bytes"])
               if reseller["traffic_cap_bytes"] else
               ("unlimited" if en else "نامحدود")))
    body = (
        (alert_html("ok", msg_text(req, msg)) if msg in MSG_FA else "")
        + '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div></div>%s%s%s'
        % ("Settings" if en else "تنظیمات",
           "Each section saves on its own." if en else
           "هر بخش جدا ذخیره می‌شود.",
           _settings_tabs_html(lang, tab), locked_note, content))
    return respond(req, 200, reseller_page(
        req, reseller, "Settings" if en else "تنظیمات", body,
        csrf=csrf))



# --------------------------------------------------------------------------
# Subscription page theme + custom domain per reseller, and the
# Imported subscription-theme converter (HTML/CSS + variables only; imported JS
# is stripped, never executed). No third-party theme is bundled: the
# converter is a tool, and only themes the operator has rights to
# should be imported.
# --------------------------------------------------------------------------

SUB_THEME_TOKENS = (
    "brand_name", "slogan", "username", "customer", "plan", "status",
    "usage", "traffic_cap", "expires_at", "subscription_url",
    "configs", "dns_servers", "registered_ip",
    "registration_password", "tenant_id", "node_name")

_IMPORTED_THEME_VAR_MAP = {
    "user.username": "username", "username": "username",
    "user.status": "status", "status": "status",
    "user.used_traffic": "usage", "used_traffic": "usage",
    "user.data_limit": "traffic_cap", "data_limit": "traffic_cap",
    "user.expire": "expires_at", "user.expires_at": "expires_at",
    "expire": "expires_at", "expires_at": "expires_at",
    "user.subscription_url": "subscription_url",
    "subscription_url": "subscription_url",
    "user.links": "configs", "links": "configs",
    "configs": "configs", "user.configs": "configs",
    "user.customer": "customer", "customer": "customer",
    "plan": "plan", "user.plan": "plan",
    "brand_name": "brand_name", "slogan": "slogan",
    "dns_servers": "dns_servers", "registered_ip": "registered_ip",
    "registration_password": "registration_password",
}


# Built-in subscription theme gallery v2: real layout families
# (inspired by successful subscription-page patterns, original code,
# no third-party assets, no external requests, lite animations).
BUILTIN_THEMES = (
    ("liquid-glass-dark", "Liquid Glass تیره", "Liquid Glass dark",
     {"bg": "#070b14", "fg": "#eef4ff", "card": "rgba(255,255,255,.07)",
      "muted": "#9db2cc", "accent": "#38bdf8", "radius": "26px",
      "family": "glass", "extra": ""}),
    ("liquid-glass-light", "Liquid Glass روشن", "Liquid Glass light",
     {"bg": "#e8eef7", "fg": "#14213a", "card": "rgba(255,255,255,.55)",
      "muted": "#5d6f8c", "accent": "#2563eb", "radius": "26px",
      "family": "glass", "extra": ""}),
    ("dashboard-tabs", "داشبورد تب‌دار", "Tabbed dashboard",
     {"bg": "#0a0e13", "fg": "#e9f1ef", "card": "#11161d",
      "muted": "#8d9d97", "accent": "#2dd4bf", "radius": "18px",
      "family": "tabs", "extra": ""}),
    ("gaming-neon", "گیمینگ نئونی", "Gaming neon",
     {"bg": "#0b0618", "fg": "#f3eaff", "card": "#170d2e",
      "muted": "#a58fd0", "accent": "#a855f7", "radius": "14px",
      "family": "gaming", "extra": ""}),
    ("minimal-white", "مینیمال سفید", "Minimal white",
     {"bg": "#f7f7f4", "fg": "#181818", "card": "#ffffff",
      "muted": "#707070", "accent": "#111111", "radius": "14px",
      "family": "minimal", "extra": ""}),
    ("terminal", "ترمینال", "Terminal",
     {"bg": "#020604", "fg": "#b6ffce", "card": "#04120a",
      "muted": "#4f9a6a", "accent": "#22c55e", "radius": "6px",
      "family": "terminal", "extra": ""}),
    ("live-clock", "ساعت و تقویم زنده", "Live clock & calendar",
     {"bg": "#0a0a12", "fg": "#f2f2fa", "card": "#14141f",
      "muted": "#9a9ab5", "accent": "#f59e0b", "radius": "22px",
      "family": "clock", "extra": ""}),
    ("big-status", "کارت بزرگ وضعیت", "Big status card",
     {"bg": "#0c0f0a", "fg": "#f4f7e8", "card": "#161b10",
      "muted": "#a3ad8d", "accent": "#84cc16", "radius": "30px",
      "family": "bigcard", "extra": ""}),
    ("sidebar-pro", "سایدبار حرفه‌ای", "Professional sidebar",
     {"bg": "#0d1117", "fg": "#e6edf3", "card": "#161b22",
      "muted": "#8b949e", "accent": "#58a6ff", "radius": "16px",
      "family": "sidebar", "extra": ""}),
    ("ocean-wave", "موج اقیانوسی", "Ocean wave",
     {"bg": "#04121f", "fg": "#e3f2fb", "card": "rgba(8,32,51,.82)",
      "muted": "#7fa8c2", "accent": "#22d3ee", "radius": "24px",
      "family": "glass", "extra": ""}),
    ("royal-gold", "مشکی طلایی سلطنتی", "Royal black gold",
     {"bg": "#0a0805", "fg": "#f5ecd7", "card": "#171208",
      "muted": "#a5936f", "accent": "#d4af37", "radius": "20px",
      "family": "bigcard", "extra": ""}),
    ("rose-neon", "صورتی نئونی", "Rose neon",
     {"bg": "#140510", "fg": "#fdeef7", "card": "#220a1e",
      "muted": "#c48ab2", "accent": "#ec4899", "radius": "26px",
      "family": "gaming", "extra": ""}),
)


def _sub_rich_css(style, accent, embeddable):
    css = """
*{box-sizing:border-box}
body{margin:0;font-family:'Vazirmatn',Tahoma,system-ui,sans-serif;
background:__BG__;color:__FG__;line-height:1.8;
font-variant-numeric:tabular-nums;min-height:100vh}
[dir=rtl] *{letter-spacing:0!important}
a{color:__ACCENT__}
.wrap{max-width:560px;margin:0 auto;padding:26px 16px 56px;position:relative}
.blob{position:fixed;border-radius:50%;filter:blur(70px);opacity:.5;
pointer-events:none;z-index:0}
.blob.a{width:340px;height:340px;background:__ACCENT__;top:-120px;
inset-inline-start:-100px}
.blob.b{width:280px;height:280px;background:#7c3aed;bottom:-120px;
inset-inline-end:-80px;opacity:.35}
.fam-glass .card,.fam-glass .hero{background:__CARD__;
backdrop-filter:blur(18px) saturate(160%);
-webkit-backdrop-filter:blur(18px) saturate(160%);
border:1px solid rgba(255,255,255,.22);
box-shadow:0 18px 44px rgba(0,0,0,.28)}
.hero,.card{position:relative;z-index:1;background:__CARD__;
border:1px solid __ACCENT__33;border-radius:__RADIUS__;
padding:24px;margin-top:16px;animation:rise .5s ease both}
@keyframes rise{from{opacity:0;transform:translateY(14px)}
to{opacity:1;transform:none}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;
transition:none!important}}
.brand{text-align:center;position:relative;z-index:1}
.brand img{width:76px;height:76px;object-fit:cover;object-position:left center;border-radius:20px}
.brand h1{margin:8px 0 0;font-size:27px;font-weight:900}
.slogan{color:__MUTED__;margin:2px 0 0}
.lang{position:relative;z-index:1;text-align:end;font-size:13px}
.pill{display:inline-block;padding:3px 14px;border-radius:999px;
background:__ACCENT__22;color:__ACCENT__;font-weight:700;font-size:13px}
.pill.off{background:#ef444422;color:#ef4444}
.hero-top{display:flex;justify-content:space-between;align-items:center;
gap:14px;flex-wrap:wrap}
.username{font-size:22px;font-weight:900;overflow-wrap:anywhere}
.plan{color:__MUTED__}
.ring-wrap{display:flex;align-items:center;gap:20px;flex-wrap:wrap;
margin-top:14px}
.ring{position:relative;width:132px;height:132px;flex:0 0 auto}
.ring svg{transform:rotate(-90deg)}
.ring .track{stroke:__ACCENT__26}
.ring .bar{stroke:__ACCENT__;stroke-linecap:round;
transition:stroke-dashoffset 1s ease}
.ring-c{position:absolute;inset:0;display:flex;flex-direction:column;
align-items:center;justify-content:center;text-align:center}
.ring-c b{font-size:24px;line-height:1.2}
.ring-c span{color:__MUTED__;font-size:12px}
.stats{display:grid;grid-template-columns:1fr 1fr;gap:12px;flex:1;
min-width:200px}
.stat{background:__ACCENT__14;border-radius:16px;padding:12px 14px}
.stat span{display:block;color:__MUTED__;font-size:12px}
.stat b{font-size:17px;overflow-wrap:anywhere}
[dir=rtl] .stat b{display:block;direction:ltr;text-align:right}
.bar-out{height:10px;border-radius:999px;background:__ACCENT__26;
overflow:hidden;margin-top:14px}
.bar-in{height:100%;background:linear-gradient(90deg,__ACCENT__,
#7c3aed);border-radius:999px;transition:width 1s ease}
h2{font-size:17px;margin:0 0 10px}
.row{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;
padding:9px 0;border-bottom:1px solid __ACCENT__22}
.row span{color:__MUTED__}.row b{overflow-wrap:anywhere;
unicode-bidi:plaintext}
.dns-row{display:flex;align-items:center;gap:10px;padding:10px 0;
border-bottom:1px solid __ACCENT__22}
.dns-row code{flex:1;overflow-wrap:anywhere;font-size:15px}
.copy{border:1px solid __ACCENT__55;background:transparent;
color:__ACCENT__;border-radius:10px;padding:6px 14px;cursor:pointer;
font:inherit;font-size:13px}
.copy:active{transform:scale(.96)}
details{padding:10px 0;border-bottom:1px solid __ACCENT__22}
summary{cursor:pointer;font-weight:700}
details p,details li{color:__MUTED__;margin:6px 0}
details ol{margin:6px 0;padding-inline-start:22px}
.guide-steps{list-style:none;margin:0;padding:0;display:grid;gap:12px}
.guide-steps li{display:flex;gap:12px;align-items:flex-start}
.guide-ico{flex:0 0 38px;width:38px;height:38px;border-radius:12px;
display:grid;place-items:center;background:__ACCENT__1f;color:__ACCENT__}
.guide-ico svg{width:20px;height:20px}
.guide-steps b{display:block}
.guide-steps span{color:__MUTED__;font-size:13.5px}
.guide-note{background:__ACCENT__14;border-radius:14px;padding:12px 14px;
margin-top:14px;font-size:13.5px}
.device-guides{margin-top:16px}
.device-guides h3{margin:0 0 6px;font-size:15px}
.device-dns{color:__MUTED__;font-size:13.5px;margin:4px 0 8px}
.device-dns code{color:__FG__;font-size:14px}
details.device-guide{border:1px solid __ACCENT__33;border-radius:14px;
padding:4px 14px;margin-top:8px;background:__ACCENT__0d}
details.device-guide summary{padding:8px 0}
details.device-guide[open]{background:__ACCENT__14}
.device-note{font-size:13px}
.guide-note p{margin:4px 0}
.support{text-align:center;color:__MUTED__;margin-top:18px;
position:relative;z-index:1}
.clock{font-size:56px;font-weight:900;text-align:center;line-height:1.25;
font-variant-numeric:tabular-nums}
.cal{text-align:center;color:__MUTED__}
.fam-terminal body,.fam-terminal .hero,.fam-terminal .card{
font-family:ui-monospace,Menlo,Consolas,monospace}
.fam-terminal .hero,.fam-terminal .card{box-shadow:0 0 0 1px __ACCENT__44,
0 0 26px __ACCENT__22}
.fam-gaming .hero{clip-path:polygon(0 0,calc(100% - 22px) 0,100% 22px,
100% 100%,22px 100%,0 calc(100% - 22px));
box-shadow:0 0 34px __ACCENT__33}
.fam-gaming .username{text-transform:uppercase}
.fam-minimal .hero,.fam-minimal .card{box-shadow:0 8px 28px rgba(0,0,0,.06);
border-color:#e6e6e0}
.fam-bigcard .hero{padding:34px 26px;text-align:center}
.fam-bigcard .ring{width:168px;height:168px;margin:8px auto}
.fam-bigcard .ring-wrap{flex-direction:column}
.tabs{display:flex;gap:8px;margin-top:16px;position:relative;z-index:1}
.tabs label{flex:1;text-align:center;padding:11px 6px;border-radius:14px;
background:__CARD__;border:1px solid __ACCENT__33;cursor:pointer;
font-weight:700}
.tab-radio{position:absolute;opacity:0;pointer-events:none}
.tab-panel{display:none}
#tab-status:checked~.panels .p-status,
#tab-dns:checked~.panels .p-dns,
#tab-guide:checked~.panels .p-guide{display:block}
#tab-status:checked~.tabs label[for=tab-status],
#tab-dns:checked~.tabs label[for=tab-dns],
#tab-guide:checked~.tabs label[for=tab-guide]{
background:__ACCENT__;color:#fff}
.layout{display:block}
.side{display:none}
.bottom-nav{display:none}
@media (min-width:900px){
.fam-sidebar .wrap{max-width:1060px}
.fam-sidebar .layout{display:grid;grid-template-columns:240px 1fr;
gap:20px;align-items:start}
.fam-sidebar .side{display:block;position:sticky;top:24px;
background:__CARD__;border:1px solid __ACCENT__33;
border-radius:__RADIUS__;padding:22px}
.fam-sidebar .side a{display:block;padding:10px 12px;border-radius:12px;
color:__FG__;text-decoration:none}
.fam-sidebar .side a:hover{background:__ACCENT__1f}
}
@media (max-width:899px){
.fam-sidebar .wrap{padding-bottom:104px}
.fam-sidebar .bottom-nav{display:flex;position:fixed;bottom:12px;
inset-inline:12px;z-index:5;background:__CARD__;
backdrop-filter:blur(16px);border:1px solid __ACCENT__44;
border-radius:20px;padding:8px;justify-content:space-around}
.fam-sidebar .bottom-nav a{color:__FG__;text-decoration:none;
font-size:13px;font-weight:700;padding:8px 10px}
}
@media (max-width:420px){.clock{font-size:44px}.stats{grid-template-columns:1fr 1fr}
.hero,.card{padding:19px}}
"""
    if embeddable:
        css += ("html{scrollbar-width:none}"
                "::-webkit-scrollbar{display:none}")
    return (css.replace("__BG__", style["bg"])
            .replace("__FG__", style["fg"])
            .replace("__CARD__", style["card"])
            .replace("__MUTED__", style["muted"])
            .replace("__ACCENT__", accent)
            .replace("__RADIUS__", style["radius"]))



def _sub_device_guide_html(en, primary="", secondary=""):
    """Per-device setup accordion for buyers (original RMD wording).

    One <details> per device with the exact manual-DNS path for that
    device, using this subscription's primary/secondary DNS and the
    IP-registration rule (the registered IP must be the public IP of
    the internet the device plays on). No app to install and no
    feature is promised that the service does not have: Android
    mobile-data DNS and the Private DNS hostname field are called
    out as different things instead of being given wrong steps.
    """
    primary = (primary or "").strip()
    secondary = (secondary or "").strip()
    dns_line = ""
    if primary:
        dns_line = (
            '<p class="device-dns"><span>%s</span> '
            '<code dir="ltr">%s</code>%s</p>'
            % ("Primary DNS" if en else "DNS اصلی", esc(primary),
               (' · <span>%s</span> <code dir="ltr">%s</code>'
                % ("Secondary DNS" if en else "DNS فرعی",
                   esc(secondary))) if secondary else ""))
    devices = [
        ("ps5", "پلی‌استیشن ۵", "PlayStation 5",
         ["اول با همان اینترنتی که کنسول به آن وصل است، در همین "
          "صفحه IP را ثبت کن.",
          "تنظیمات ← شبکه (Network) ← تنظیمات (Settings) ← "
          "تنظیم اتصال اینترنت (Set Up Internet Connection).",
          "شبکهٔ Wi-Fi یا کابل خودت را انتخاب کن و وارد تنظیمات "
          "پیشرفته (Advanced Settings) شو.",
          "DNS را روی دستی (Manual) بگذار؛ DNS اصلی و فرعی بالای "
          "همین آموزش را وارد کن و تأیید/ذخیره کن.",
          "یک بار کنسول را ری‌استارت کن و بازی را تست کن."],
         ["First register your IP on this page while connected to "
          "the same internet the console uses.",
          "Settings → Network → Settings → Set Up Internet "
          "Connection.",
          "Pick your Wi-Fi network or LAN cable and open Advanced "
          "Settings.",
          "Set DNS to Manual, enter the primary and secondary DNS "
          "shown above, and confirm/save.",
          "Restart the console once and test your game."],
         "", ""),
        ("ps4", "پلی‌استیشن ۴", "PlayStation 4",
         ["اول با همان اینترنتی که کنسول به آن وصل است، در همین "
          "صفحه IP را ثبت کن.",
          "تنظیمات ← شبکه (Network) ← تنظیم اتصال اینترنت "
          "(Set Up Internet Connection) ← Wi-Fi یا کابل شبکه.",
          "حالت سفارشی (Custom) را انتخاب کن؛ IP را خودکار "
          "(Automatic) و DHCP را «مشخص نکن» (Do Not Specify) بگذار.",
          "DNS را دستی (Manual) کن و DNS اصلی و فرعی بالای همین "
          "آموزش را وارد کن.",
          "MTU را خودکار و پروکسی را «استفاده نکن» (Do Not Use) "
          "بگذار، ذخیره کن و کنسول را ری‌استارت کن."],
         ["First register your IP on this page while connected to "
          "the same internet the console uses.",
          "Settings → Network → Set Up Internet Connection → "
          "Wi-Fi or LAN cable.",
          "Choose Custom; keep IP Automatic and DHCP Host Name on "
          "Do Not Specify.",
          "Set DNS to Manual and enter the primary and secondary "
          "DNS shown above.",
          "Keep MTU Automatic and Proxy Server on Do Not Use, "
          "save, and restart the console."],
         "", ""),
        ("xbox", "ایکس‌باکس", "Xbox",
         ["اول با همان اینترنتی که کنسول به آن وصل است، در همین "
          "صفحه IP را ثبت کن.",
          "تنظیمات (Settings) ← عمومی (General) ← تنظیمات شبکه "
          "(Network settings) ← تنظیمات پیشرفته "
          "(Advanced settings).",
          "تنظیمات DNS (DNS settings) ← دستی (Manual).",
          "DNS اصلی و فرعی بالای همین آموزش را وارد کن و ذخیره کن.",
          "کنسول را یک بار ری‌استارت کن و بازی را تست کن."],
         ["First register your IP on this page while connected to "
          "the same internet the console uses.",
          "Settings → General → Network settings → Advanced "
          "settings.",
          "DNS settings → Manual.",
          "Enter the primary and secondary DNS shown above and "
          "save.",
          "Restart the console once and test your game."],
         "", ""),
        ("switch", "نینتندو سوییچ", "Nintendo Switch",
         ["اول با همان اینترنتی که دستگاه به آن وصل است، در همین "
          "صفحه IP را ثبت کن.",
          "تنظیمات سیستم (System Settings) ← اینترنت "
          "(Internet) ← تنظیمات اینترنت (Internet Settings).",
          "شبکهٔ خودت را انتخاب کن ← تغییر تنظیمات "
          "(Change Settings).",
          "DNS را دستی (Manual) کن و DNS اصلی و فرعی بالای همین "
          "آموزش را وارد کن و ذخیره کن.",
          "دستگاه را یک بار ری‌استارت کن و بازی را تست کن."],
         ["First register your IP on this page while connected to "
          "the same internet the device uses.",
          "System Settings → Internet → Internet Settings.",
          "Select your network → Change Settings.",
          "Set DNS to Manual, enter the primary and secondary DNS "
          "shown above, and save.",
          "Restart the device once and test your game."],
         "", ""),
        ("android", "گوشی اندروید (Wi-Fi)", "Android phone (Wi-Fi)",
         ["با همان Wi-Fi که بازی می‌کنی، در همین صفحه IP را ثبت کن.",
          "تنظیمات ← شبکه و اینترنت ← اینترنت ← روی شبکهٔ Wi-Fi "
          "خودت بزن (چرخ‌دنده/ویرایش).",
          "تنظیمات IP را روی ثابت (Static) بگذار تا خانه‌های DNS "
          "باز شوند؛ IP و آدرس روتر را همان مقداری که خودش نشان "
          "می‌دهد نگه دار و عوض نکن.",
          "DNS 1 را DNS اصلی و DNS 2 را DNS فرعی بالای همین "
          "آموزش بگذار و ذخیره کن.",
          "Wi-Fi را یک بار خاموش و روشن کن و بازی را تست کن."],
         ["Register your IP on this page over the same Wi-Fi you "
          "play on.",
          "Settings → Network & internet → Internet → tap your "
          "Wi-Fi network (gear/edit).",
          "Set IP settings to Static so the DNS fields appear; "
          "keep the IP address and router address exactly as shown.",
          "Put the primary DNS above in DNS 1 and the secondary "
          "in DNS 2, then save.",
          "Toggle Wi-Fi off and on once and test your game."],
         "این تنظیم فقط برای همان Wi-Fi است. روی اینترنت موبایل "
         "(دیتا) این روش کار نمی‌کند و خانهٔ «DNS خصوصی» "
         "(Private DNS) جای دیگری است؛ آدرس عددی DNS را آنجا "
         "وارد نکن.",
         "This only applies to that Wi-Fi network. It does not "
         "change mobile-data DNS, and the Private DNS field is a "
         "different setting — do not type the numeric DNS there."),
        ("iphone", "آیفون و آیپد (Wi-Fi)", "iPhone & iPad (Wi-Fi)",
         ["با همان Wi-Fi که بازی می‌کنی، در همین صفحه IP را ثبت کن.",
          "تنظیمات ← Wi-Fi ← روی علامت (i) کنار شبکهٔ خودت بزن.",
          "پیکربندی DNS (Configure DNS) ← دستی (Manual).",
          "سرورهای قبلی را حذف کن، با + DNS اصلی و فرعی بالای "
          "همین آموزش را اضافه کن و ذخیره (Save) کن.",
          "Wi-Fi را یک بار خاموش و روشن کن و بازی را تست کن."],
         ["Register your IP on this page over the same Wi-Fi you "
          "play on.",
          "Settings → Wi-Fi → tap the (i) next to your network.",
          "Configure DNS → Manual.",
          "Remove the old servers, add the primary and secondary "
          "DNS shown above with +, and Save.",
          "Toggle Wi-Fi off and on once and test your game."],
         "این تنظیم فقط برای همان شبکهٔ Wi-Fi ذخیره می‌شود؛ روی "
         "اینترنت موبایل (دیتا) اعمال نمی‌شود.",
         "This is saved for that Wi-Fi network only; it does not "
         "apply to mobile data."),
        ("windows", "کامپیوتر ویندوز", "Windows PC",
         ["با همان اینترنتی که کامپیوتر به آن وصل است، در همین "
          "صفحه IP را ثبت کن.",
          "تنظیمات ← شبکه و اینترنت ← Wi-Fi یا اترنت ← اتصال "
          "فعلی خودت.",
          "کنار «تخصیص سرور DNS» (DNS server assignment) ویرایش "
          "(Edit) را بزن و حالت دستی (Manual) را انتخاب کن.",
          "IPv4 را روشن کن؛ DNS ترجیحی (Preferred) را DNS اصلی "
          "و جایگزین (Alternate) را DNS فرعی بالای همین آموزش "
          "بگذار و ذخیره کن.",
          "بازی یا مرورگر را ببند و دوباره باز کن و تست کن."],
         ["Register your IP on this page over the same internet "
          "the PC uses.",
          "Settings → Network & internet → Wi-Fi or Ethernet → "
          "your current connection.",
          "Next to DNS server assignment choose Edit, then Manual.",
          "Turn IPv4 on; put the primary DNS above as Preferred "
          "and the secondary as Alternate, then save.",
          "Reopen your game or browser and test."],
         "", ""),
        ("macos", "مک (macOS)", "Mac (macOS)",
         ["با همان اینترنتی که مک به آن وصل است، در همین صفحه "
          "IP را ثبت کن.",
          "تنظیمات سیستم ← شبکه (Network) ← سرویس فعال خودت "
          "(Wi-Fi یا اترنت) ← جزئیات (Details).",
          "بخش DNS را باز کن و با + DNS اصلی و فرعی بالای همین "
          "آموزش را اضافه کن.",
          "تأیید (OK) و اعمال (Apply) کن.",
          "بازی یا مرورگر را ببند و دوباره باز کن و تست کن."],
         ["Register your IP on this page over the same internet "
          "the Mac uses.",
          "System Settings → Network → your active service "
          "(Wi-Fi or Ethernet) → Details.",
          "Open DNS and add the primary and secondary DNS shown "
          "above with +.",
          "Confirm with OK and Apply.",
          "Reopen your game or browser and test."],
         "", ""),
        ("router", "روتر (همهٔ دستگاه‌های خانه)",
         "Router (every device at home)",
         ["با اینترنت خانه، در همین صفحه IP را ثبت کن؛ همهٔ "
          "دستگاه‌های پشت روتر با همان IP دیده می‌شوند.",
          "صفحهٔ تنظیمات روتر را باز کن؛ آدرس و رمز ورود معمولاً "
          "روی برچسب خود روتر نوشته شده.",
          "در بخش اینترنت (Internet/WAN) یا DHCP، DNS اصلی و "
          "فرعی بالای همین آموزش را وارد کن.",
          "ذخیره کن و روتر را یک بار ری‌استارت کن.",
          "روی یکی از دستگاه‌ها بازی را تست کن؛ اگر نشد، DNS را "
          "روی خود همان دستگاه طبق آموزش خودش بگذار."],
         ["Register your IP on this page over your home internet; "
          "every device behind the router shares that IP.",
          "Open the router settings page; its address and login "
          "are usually printed on the router label.",
          "In Internet/WAN or DHCP, enter the primary and "
          "secondary DNS shown above.",
          "Save and restart the router once.",
          "Test a game on one device; if it does not work, set "
          "the DNS on that device itself using its own steps."],
         "بعضی اینترنت‌ها اجازهٔ تغییر DNS روتر را نمی‌دهند؛ در "
         "آن صورت تنظیم روی خود دستگاه (کنسول/گوشی/کامپیوتر) "
         "راه درست است.",
         "Some providers lock the router DNS; in that case set "
         "the DNS on the device itself (console/phone/PC)."),
        ("tv", "تلویزیون هوشمند", "Smart TV",
         ["با همان اینترنتی که تلویزیون به آن وصل است، در همین "
          "صفحه IP را ثبت کن.",
          "تنظیمات ← شبکه ← وضعیت/تنظیمات اتصال ← تنظیمات IP "
          "یا DNS (اسم دقیقش در هر برند فرق می‌کند).",
          "DNS را دستی کن و DNS اصلی بالای همین آموزش را وارد کن؛ "
          "اگر خانهٔ DNS دوم هم بود، DNS فرعی را بگذار.",
          "ذخیره کن و تلویزیون را یک بار خاموش و روشن کن."],
         ["Register your IP on this page over the same internet "
          "the TV uses.",
          "Settings → Network → connection settings → IP/DNS "
          "settings (the exact name differs by brand).",
          "Set DNS to manual and enter the primary DNS shown "
          "above; if there is a second DNS field, add the "
          "secondary too.",
          "Save and restart the TV once."],
         "", ""),
    ]
    items = "".join(
        '<details class="device-guide" data-device="%s">'
        '<summary>%s</summary><ol>%s</ol>%s</details>'
        % (key, esc(en_name if en else fa_name),
           "".join("<li>%s</li>" % esc(item)
                   for item in (en_steps if en else fa_steps)),
           ('<p class="device-note">%s</p>'
            % esc(en_note if en else fa_note))
           if (en_note if en else fa_note) else "")
        for key, fa_name, en_name, fa_steps, en_steps, fa_note,             en_note in devices)
    return ('<div class="device-guides"><h3>%s</h3>%s%s</div>'
            % ("Setup by device" if en else "آموزش تنظیم هر دستگاه",
               dns_line, items))


def _sub_guide_html(en, primary="", secondary=""):
    """Simple step-by-step setup guide for buyers. No ports, no
    technical terms: register IP, copy DNS, enter it, restart, test."""
    icons = {
        "ip": '<path d="M12 21s-7-5.5-7-11a7 7 0 1 1 14 0c0 5.5-7 11-7 11z"/><circle cx="12" cy="10" r="2.6"/>',
        "copy": '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>',
        "gear": '<circle cx="12" cy="12" r="3.2"/><path d="M12 2.8v3M12 18.2v3M2.8 12h3M18.2 12h3M5.5 5.5l2.1 2.1M16.4 16.4l2.1 2.1M18.5 5.5l-2.1 2.1M7.6 16.4l-2.1 2.1"/>',
        "restart": '<path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 3v4h-4"/>',
        "play": '<path d="M7 5.5v13l11-6.5z"/>',
    }

    def step(icon, title_fa, title_en, text_fa, text_en):
        return ('<li><span class="guide-ico"><svg viewBox="0 0 24 24" '
                'fill="none" stroke="currentColor" stroke-width="1.8" '
                'stroke-linecap="round" stroke-linejoin="round" '
                'aria-hidden="true">%s</svg></span><div><b>%s</b>'
                '<span>%s</span></div></li>'
                % (icons[icon], title_en if en else title_fa,
                   text_en if en else text_fa))

    steps = "".join([
        step("ip", "۱. اول IP خودت را ثبت کن", "1. Register your IP first",
             "با همان اینترنتی که دستگاهت به آن وصل است این صفحه "
             "را باز کن، رمز ثبت IP را که از فروشنده گرفته‌ای وارد "
             "کن و دکمهٔ «ثبت IP من» را بزن. اگر سقف IP پر بود، "
             "اول IP قدیمی را حذف یا جایگزین کن. هر وقت اینترنت یا "
             "IP‌ات عوض شد، دوباره همین کار را بکن.",
             "Open this page on the same internet your device "
             "uses, enter the registration password you received "
             "from the seller, and tap «Register my IP». If your IP "
             "limit is full, delete or replace the old IP first. "
             "Repeat whenever your internet or IP changes."),
        step("copy", "۲. DNS را کپی کن", "2. Copy the DNS",
             "DNS اصلی و فرعی بالای همین صفحه را با دکمهٔ کپی "
             "بردار؛ در آموزش هر دستگاه هم نوشته شده‌اند.",
             "Copy the primary and secondary DNS shown above; "
             "they are also written in each device guide below."),
        step("gear", "۳. در دستگاهت واردش کن",
             "3. Enter it on your device",
             "در تنظیمات اینترنت دستگاه، DNS را روی حالت دستی بگذار و "
             "آدرس کپی‌شده را وارد کن. راهنمای هر دستگاه پایین آمده.",
             "In your device's internet settings, set DNS to manual "
             "and paste the copied address. Per-device steps are "
             "below."),
        step("restart", "۴. ذخیره و ری‌استارت کن",
             "4. Save and restart",
             "تنظیمات را ذخیره کن و یک بار اینترنت یا خود دستگاه را "
             "خاموش و روشن کن.",
             "Save, then restart your internet connection or the "
             "device once."),
        step("play", "۵. بازی را تست کن", "5. Test your game",
             "بازی را باز کن و وارد شو. اگر وصل نشد، اول ببین IP "
             "ثبت‌شده با IP فعلی‌ات یکی است و DNS درست وارد شده؛ بعد "
             "به پشتیبانی پیام بده.",
             "Open your game and sign in. If it does not connect, "
             "check the registered IP matches your current IP and "
             "the DNS was typed correctly, then message support."),
    ])
    device_html = _sub_device_guide_html(
        en, primary, secondary)
    notes = (
        '<div class="guide-note">'
        '<p><b>%s</b> %s</p><p>%s</p><p>%s</p></div>'
        % ("این VPN نیست." if not en else "This is not a VPN.",
           "فقط DNS دستگاهت عوض می‌شود و برنامه‌ای نصب نمی‌کنی."
           if not en else
           "Only your device DNS changes; you install nothing.",
           "اگر دستگاهت فقط IP عددی قبول می‌کند و DNS اصلی این "
           "صفحه عددی نیست، حدس نزن؛ از فروشنده آدرس عددی بگیر. "
           "دانلود و آپدیت بازی هم اگر برای حسابت باز باشد ممکن "
           "است از حجم اشتراکت کم کند."
           if not en else
           "If your device only accepts a numeric IP and the "
           "primary DNS here is not numeric, do not guess — ask "
           "the seller for the numeric address. Game downloads "
           "and updates may also use your subscription volume "
           "when they are open for your account.",
           "برای برگشت به حالت عادی، در همان تنظیمات DNS را روی "
           "«خودکار» بگذار."
           if not en else
           "To go back to normal, set DNS to «Automatic» in the "
           "same settings."))
    return ('<div class="card" id="guide"><h2>%s</h2>'
            '<ol class="guide-steps">%s</ol>%s%s</div>'
            % ("راهنمای تنظیم، قدم‌به‌قدم" if not en else
               "Setup guide, step by step",
               steps, device_html, notes))


def _subscription_rich_page(req, conn, user, reseller, values, style,
                            sample, sub_token, reg_message, reg_ok,
                            status, embeddable):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    accent = style["accent"]
    if reseller and normalize_neon_color(reseller["neon_color"]):
        accent = normalize_neon_color(reseller["neon_color"])
    now = int(time.time())
    cap = user["traffic_cap_bytes"] or 0
    used = user["usage_bytes"] or 0
    percent = min(100, round(used * 100 / cap)) if cap else 0
    circumference = 2 * 3.14159 * 54
    dash = circumference * (100 - percent) / 100
    if user["expires_at"]:
        days = max(0, (int(user["expires_at"]) - now + 86399) // 86400)
        days_text = "%d %s" % (days, "days" if en else "روز")
    else:
        days_text = "∞"
    node = get_logical_node(conn, user["node_id"]) \
        if user["node_id"] else None
    gateway = get_gateway(conn, node["gateway_id"]) if node else None
    primary, secondary = gateway_dns_pair(gateway)
    primary = primary or "—"
    dns_rows = "".join(
        '<div class="dns-row"><span>%s</span><code dir="ltr">%s</code>'
        '<button class="copy" type="button" data-copy="%s">%s</button>'
        '</div>' % (label, esc(item), esc(item),
                    "Copy" if en else "کپی")
        for label, item in (("Primary", primary),
                            ("Secondary", secondary)))
    logo = ""
    logo_data = (reseller["sub_logo_data"] if reseller else "") \
        or master_branding(conn)["logo"] \
        or ("" if reseller else DEFAULT_LOGO_URL)
    if logo_data:
        logo = '<img src="%s" alt="">' % esc(logo_data)
    active = values["status"] == "active"
    support = ""
    if reseller and reseller["bot_username"]:
        support = ('<p class="support">%s: <b dir="ltr">%s</b></p>'
                   % ("Support" if en else "پشتیبانی",
                      esc(reseller["bot_username"])))
    guide = _sub_guide_html(en, primary, secondary)
    hero = (
        '<section class="hero" id="status">'
        '<div class="hero-top"><div><div class="username">%s</div>'
        '<div class="plan">%s · %s</div></div>'
        '<span class="pill%s">%s</span></div>'
        '<div class="ring-wrap"><div class="ring">'
        '<svg width="132" height="132" viewBox="0 0 132 132">'
        '<circle class="track" cx="66" cy="66" r="54" fill="none" '
        'stroke-width="11"/><circle class="bar" cx="66" cy="66" '
        'r="54" fill="none" stroke-width="11" '
        'stroke-dasharray="%.1f" stroke-dashoffset="%.1f"/></svg>'
        '<div class="ring-c"><b>%s%%</b><span>%s</span></div></div>'
        '<div class="stats">'
        '<div class="stat"><span>%s</span><b>%s</b></div>'
        '<div class="stat"><span>%s</span><b>%s</b></div>'
        '<div class="stat"><span>%s</span><b>%s</b></div>'
        '<div class="stat"><span>%s</span><b>%s</b></div>'
        '</div></div>'
        '<div class="bar-out"><div class="bar-in" '
        'style="width:%d%%"></div></div></section>'
        % (esc(values["username"]), esc(values["plan"]),
           esc(values["customer"] or "—"),
           "" if active else " off",
           esc({"active": "فعال", "disabled": "غیرفعال",
                "expired": "منقضی"}.get(values["status"],
                                        values["status"])
               if not en else values["status"].title()),
           circumference, dash,
           percent, "used" if en else "مصرف‌شده",
           "Usage" if en else "مصرف", esc(values["usage"]),
           "Traffic cap" if en else "سقف حجم",
           esc(values["traffic_cap"]),
           "Days left" if en else "روزهای مانده", esc(days_text),
           "Expiry" if en else "انقضا", esc(values["expires_at"]),
           percent))
    ip_card = (
        '<div class="card" id="ip"><h2>%s</h2>'
        '<div class="row"><span>%s</span><b dir="ltr">%s</b></div>'
        '<div class="row"><span>%s</span><b dir="ltr">%s</b></div>%s'
        '</div>'
        % ("IP registration" if en else "ثبت IP",
           "Registered IP" if en else "IP ثبت‌شده",
           esc(values["registered_ip"]),
           "Your current IP" if en else "IP فعلی شما",
           esc(req.ip or "—"),
           register_ip_form_html(req, sub_token or "sample", req.ip,
                                 reg_message, reg_ok, user=user)))
    games = "".join('<span class="pill">%s</span> ' % esc(fa if not en else en_name)
                    for _k, en_name, fa in PLAN_POLICY_CATALOG)
    dns_card = ('<div class="card" id="dns"><h2>%s</h2>%s'
                '<h2 style="margin-top:14px">%s</h2><p>%s</p></div>'
                % ("DNS servers" if en else "سرورهای DNS", dns_rows,
                   "Active games" if en else "بازی‌های فعال", games))
    clock_card = ""
    if style["family"] == "clock":
        clock_card = ('<div class="card"><div class="clock" '
                      'id="live-clock">--:--:--</div>'
                      '<div class="cal" id="live-date"></div></div>')
    family = style["family"]
    if family == "tabs":
        main = (
            '<input class="tab-radio" type="radio" name="subtab" '
            'id="tab-status" checked>'
            '<input class="tab-radio" type="radio" name="subtab" '
            'id="tab-dns">'
            '<input class="tab-radio" type="radio" name="subtab" '
            'id="tab-guide">'
            '<div class="tabs">'
            '<label for="tab-status">%s</label>'
            '<label for="tab-dns">DNS</label>'
            '<label for="tab-guide">%s</label></div>'
            '<div class="panels">'
            '<div class="tab-panel p-status">%s%s</div>'
            '<div class="tab-panel p-dns">%s</div>'
            '<div class="tab-panel p-guide">%s</div></div>'
            % ("Status" if en else "وضعیت",
               "Guide" if en else "راهنما",
               hero, ip_card, dns_card, guide))
    elif family == "sidebar":
        nav_links = (
            '<a href="#status">%s</a><a href="#dns">DNS</a>'
            '<a href="#ip">%s</a><a href="#guide">%s</a>'
            % ("Status" if en else "وضعیت",
               "Register IP" if en else "ثبت IP",
               "Guide" if en else "راهنما"))
        main = ('<div class="layout"><aside class="side">%s</aside>'
                '<div>%s%s%s%s</div></div>'
                '<nav class="bottom-nav">%s</nav>'
                % (nav_links, hero, dns_card, ip_card, guide,
                   nav_links))
    else:
        main = clock_card + hero + dns_card + ip_card + guide
    direction = "rtl" if lang == "fa" else "ltr"
    html_doc = (
        '<!DOCTYPE html><html lang="%s" dir="%s"><head>'
        '<meta charset="utf-8"><meta name="viewport" '
        'content="width=device-width,initial-scale=1">'
        '<title>%s</title>%s<style>'
        "@font-face{font-family:'Vazirmatn';"
        "src:url('/assets/vazirmatn-var.woff2') format('woff2');"
        "font-weight:100 900;font-display:swap}"
        '%s</style></head><body class="fam-%s">'
        '<div class="blob a"></div><div class="blob b"></div>'
        '<div class="wrap"><div class="lang">'
        '<a href="/lang/en">EN</a> · <a href="/lang/fa">FA</a></div>'
        '<header class="brand">%s<h1>%s</h1>'
        '<p class="slogan">%s</p></header>%s%s'
        '<p class="support">%s</p></div>'
        '<script>'
        'document.querySelectorAll("[data-copy]").forEach(function(b){'
        'b.addEventListener("click",function(){'
        'var t=b.getAttribute("data-copy");'
        'if(navigator.clipboard){navigator.clipboard.writeText(t);}'
        'b.textContent="✓";setTimeout(function(){'
        'b.textContent="%s";},1400);});});'
        'var c=document.getElementById("live-clock");'
        'if(c){var tick=function(){var d=new Date();'
        'c.textContent=d.toLocaleTimeString("%s");'
        'document.getElementById("live-date").textContent='
        'd.toLocaleDateString("%s",{weekday:"long",day:"numeric",'
        'month:"long",year:"numeric"});};tick();'
        'setInterval(tick,1000);}'
        '</script></body></html>'
        % (lang, direction, esc(values["brand_name"]),
           ('<link rel="icon" href="%s">' % esc(logo_data))
           if logo_data else "",
           _sub_rich_css(style, accent, embeddable), family,
           logo, esc(values["brand_name"]), esc(values["slogan"]),
           main, support,
           "Sample preview" if sample and en else
           "پیش‌نمایش نمونه" if sample else "",
           "Copy" if en else "کپی",
           "en-GB" if en else "fa-IR",
           "en-GB" if en else "fa-IR"))
    return respond(req, status, html_doc.encode("utf-8"),
                   embeddable=embeddable)


def builtin_theme(key):
    for theme_key, fa, en, style in BUILTIN_THEMES:
        if theme_key == key:
            return {"key": key, "fa": fa, "en": en, "style": style}
    return None


def _gallery_html(lang, base, csrf, active_id, resellers=None):
    """Gallery cards with live sample previews (mobile-width frame;
    the preview page itself is responsive for desktop checks)."""
    en = lang == "en"
    cards = []
    for key, fa, en_name, style in BUILTIN_THEMES:
        theme_id = "builtin:" + key
        active = active_id == theme_id
        cards.append(
            '<div class="card" style="margin:0">'
            '<div style="display:flex;justify-content:space-between;'
            'gap:10px;flex-wrap:wrap"><b>%s</b>%s</div>'
            '<iframe sandbox title="%s" loading="lazy" '
            'src="%s/builtin/%s/preview" '
            'style="width:100%%;max-width:360px;height:340px;'
            'border:1px solid var(--line2);border-radius:14px;'
            'display:block;margin:12px auto;background:%s"></iframe>'
            '<form method="post" action="%s/builtin/%s/activate">%s'
            '<button class="btn small" type="submit"%s>%s</button> '
            '<a class="btn ghost small" target="_blank" '
            'href="%s/builtin/%s/preview">%s</a></form></div>'
            % (esc(en_name if en else fa),
               ('<span class="badge b-active">%s</span>'
                % ("Active" if en else "فعال")) if active else "",
               esc(en_name if en else fa), base, key, style["bg"],
               base, key, csrf_field(csrf),
               " disabled" if active else "",
               "Activate" if en else "فعال‌سازی",
               base, key,
               "Full preview" if en else "پیش‌نمایش کامل"))
    assign = ""
    if resellers is not None:
        options = "".join(
            '<option value="%s">%s (%s)</option>'
            % (esc(r["id"]), esc(r["brand_name"] or r["username"]),
               esc(r["username"])) for r in resellers)
        theme_options = "".join(
            '<option value="builtin:%s">%s</option>'
            % (key, esc(en_name if en else fa))
            for key, fa, en_name, _s in BUILTIN_THEMES)
        assign = (
            '<div class="card"><h2>%s</h2>'
            '<form method="post" action="/admin/themes/assign">%s'
            '<label>%s</label><select name="reseller_id">%s</select>'
            '<label>%s</label><select name="theme_id">'
            '<option value="">%s</option>%s</select>'
            '<label class="check"><input type="checkbox" '
            'name="lock" value="1"><span>%s</span></label>'
            '<div class="form-foot"><button class="btn" '
            'type="submit">%s</button></div></form></div>'
            % ("Assign theme to a reseller" if en else
               "اختصاص تم به نماینده", csrf_field(csrf),
               "Reseller" if en else "نماینده", options,
               "Theme" if en else "تم",
               "Default (panel theme)" if en else
               "پیش‌فرض (تم پنل)", theme_options,
               "Lock so the reseller cannot change it" if en else
               "قفل شود تا نماینده نتواند عوض کند",
               "Assign" if en else "اختصاص"))
    return ('<div class="card"><h2>%s</h2>'
            '<div style="display:grid;gap:16px;'
            'grid-template-columns:repeat(auto-fit,minmax('
            'min(100%%,300px),1fr))">%s</div></div>%s'
            % ("Panel exclusive templates (12 built-in)" if en else
               "تمپلیت‌های اختصاصی پنل (۱۲ تم داخلی)",
               "".join(cards), assign))


def sanitize_theme_html(raw):
    """Strip scripts/embeds/forms/handlers/external resources.

    Returns (clean_html, removed_report_list). CSS is kept after
    removing imports and external url() references.
    """
    removed = []
    html_text = raw or ""
    for tag in ("script", "iframe", "object", "embed", "form",
                "noscript", "template", "svg", "math", "base",
                "link", "meta", "title"):
        pattern = re.compile(
            r"<%s\b[^>]*>.*?</%s\s*>" % (tag, tag),
            re.IGNORECASE | re.DOTALL)
        html_text, count = pattern.subn("", html_text)
        if count:
            removed.append(tag)
        pattern = re.compile(r"<%s\b[^>]*/?>" % tag, re.IGNORECASE)
        html_text, count = pattern.subn("", html_text)
        if count and tag not in removed:
            removed.append(tag)
    # Jinja control tags ({% for/if %}) cannot run here; drop them and
    # keep the inner markup once.
    html_text, count = re.subn(r"\{%.*?%\}", "", html_text,
                               flags=re.DOTALL)
    if count:
        removed.append("jinja-tags")

    def clean_style(match):
        css = match.group(1)
        css = re.sub(r"@import[^;]+;", "", css, flags=re.IGNORECASE)
        css = re.sub(r"url\(\s*['\"]?(?:https?:)?//[^)]*\)", "none",
                     css, flags=re.IGNORECASE)
        css = re.sub(r"expression\s*\([^)]*\)", "", css,
                     flags=re.IGNORECASE)
        css = re.sub(r"(behavior|-moz-binding)\s*:[^;]+;", "", css,
                     flags=re.IGNORECASE)
        return "<style>%s</style>" % css

    html_text = re.sub(r"<style\b[^>]*>(.*?)</style\s*>", clean_style,
                       html_text, flags=re.IGNORECASE | re.DOTALL)
    # Event handlers and dangerous URLs.
    html_text, count = re.subn(
        r"\son\w+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)", "",
        html_text, flags=re.IGNORECASE)
    if count:
        removed.append("event-handlers")
    html_text, count = re.subn(
        r"\s(?:href|src|action|formaction|xlink:href)\s*=\s*"
        r"(?:\"(?:javascript:|data:text/html|vbscript:)[^\"]*\"|"
        r"'(?:javascript:|data:text/html|vbscript:)[^']*')",
        "", html_text, flags=re.IGNORECASE)
    if count:
        removed.append("dangerous-urls")
    # External resources: no third-party requests from a theme.
    def drop_external(match):
        removed.append("external-resource")
        return ' %s="#"' % match.group(1)

    html_text = re.sub(
        r"\s(src|href)\s*=\s*(?:\"(?:https?:)?//[^\"]*\"|"
        r"'(?:https?:)?//[^']*')",
        drop_external, html_text, flags=re.IGNORECASE)
    html_text = re.sub(
        r"\sstyle\s*=\s*(?:\"[^\"]*(?:expression|javascript:)[^\"]*\"|"
        r"'[^']*(?:expression|javascript:)[^']*')",
        "", html_text, flags=re.IGNORECASE)
    return html_text.strip(), sorted(set(removed))


def convert_imported_subscription_theme(raw):
    """Convert an imported subscription theme to RMD tokens.

    HTML/CSS and variables convert; JavaScript is stripped (it cannot
    be converted safely), so interactive JS features of the original
    theme do not carry over. Returns (html, report).
    """
    converted, removed = sanitize_theme_html(raw)
    mapped = []
    unknown = []

    def replace_var(match):
        name = match.group(1).strip().lower()
        target = _IMPORTED_THEME_VAR_MAP.get(name)
        if target:
            mapped.append("%s->%s" % (name, target))
            return "{{%s}}" % target
        if name in SUB_THEME_TOKENS:
            mapped.append(name)
            return "{{%s}}" % name
        unknown.append(name)
        return ""

    converted = re.sub(r"\{\{\s*([A-Za-z0-9_.]+)[^}]*\}\}",
                       replace_var, converted)
    if "<html" not in converted.lower():
        converted = ("<!DOCTYPE html><html><head><meta charset="
                     "\"utf-8\"><meta name=\"viewport\" content="
                     "\"width=device-width,initial-scale=1\"></head>"
                     "<body>%s</body></html>" % converted)
    return converted, {"removed": removed,
                       "mapped": sorted(set(mapped)),
                       "unknown_variables": sorted(set(unknown))}


def render_theme_tokens(html_text, values):
    def replace(match):
        return esc(values.get(match.group(1), ""))
    return re.sub(r"\{\{\s*([a-z_]+)\s*\}\}", replace, html_text)


def ensure_user_sub_token(app, conn, user):
    """Raw subscription token for display; hash+encrypted at rest."""
    fresh = conn.execute(
        "SELECT * FROM node_users WHERE id=?", (user["id"],)).fetchone()
    if fresh is not None:
        user = fresh
    if user["sub_token_enc"]:
        raw = decrypt_secret(app, user["sub_token_enc"])
        if raw:
            return raw
    raw = "rmd_sub_" + secrets.token_urlsafe(24)
    conn.execute(
        "UPDATE node_users SET sub_token_hash=?,sub_token_enc=? "
        "WHERE id=?",
        (node_secret_hash(raw), encrypt_secret(app, raw), user["id"]))
    conn.commit()
    return raw


def ensure_user_reg_password(app, conn, user):
    """IP-registration password; hash + encrypted at rest, shown
    only to the owning admin/reseller."""
    fresh = conn.execute(
        "SELECT * FROM node_users WHERE id=?", (user["id"],)).fetchone()
    if fresh is not None:
        user = fresh
    if user["reg_password_enc"]:
        raw = decrypt_secret(app, user["reg_password_enc"])
        if raw:
            return raw
    raw = secrets.token_urlsafe(9)
    conn.execute(
        "UPDATE node_users SET reg_password_hash=?,"
        "reg_password_enc=? WHERE id=?",
        (node_secret_hash(raw), encrypt_secret(app, raw), user["id"]))
    conn.commit()
    return raw


def regenerate_user_reg_password(app, conn, user):
    """Replace the IP-registration password; the old one stops working."""
    raw = secrets.token_urlsafe(9)
    conn.execute(
        "UPDATE node_users SET reg_password_hash=?,"
        "reg_password_enc=?,updated_at=? WHERE id=?",
        (node_secret_hash(raw), encrypt_secret(app, raw),
         app.now(), user["id"]))
    conn.commit()
    return raw


def registered_ip_summary(user, lang):
    ips = parse_registered_ips(user["registered_ip"])
    cap = max(1, int(user["max_clients"] or 1))
    label = ("%d of %d IPs registered" % (len(ips), cap)
             if lang == "en" else
             "%d از %d IP ثبت شده" % (len(ips), cap))
    return label + (": " + ", ".join(ips) if ips else "")


def _created_user_delivery(app, conn, req, lang, users,
                           action_base):
    created = (req.query.get("created") or "").strip()
    if not created:
        return ""
    for user in users:
        if user["id"] == created:
            return _reg_password_note(
                app, conn, user, lang,
                "%s/%s/regen-reg-password" % (action_base, user["id"]))
    return ""


def _reg_password_note(app, conn, user, lang, action_url=""):
    en = lang == "en"
    password = ensure_user_reg_password(app, conn, user)
    token = ensure_user_sub_token(app, conn, user)
    sub_url = subscription_url(app, conn, user, token)
    regen = ""
    if action_url:
        regen = (
            '<button class="btn ghost small" type="submit" '
            'formaction="%s" formnovalidate>%s</button>'
            % (esc(action_url),
               "New password" if en else "ساخت رمز تازه"))
    _node = get_logical_node(conn, user["node_id"]) if user["node_id"] else None
    _gw = get_gateway(conn, _node["gateway_id"]) if _node else None
    _primary, _secondary = gateway_dns_pair(_gw)
    _primary = _primary or "—"
    _dns_html = (
        '<label style="margin-top:10px">Primary DNS</label>'
        '<div class="grid2" style="align-items:end">'
        '<input type="text" readonly dir="ltr" value="%s">'
        '<div><button class="btn ghost small" type="button" data-copy="%s">%s</button></div></div>'
        '<label style="margin-top:10px">Secondary DNS</label>'
        '<div class="grid2" style="align-items:end">'
        '<input type="text" readonly dir="ltr" value="%s">'
        '<div><button class="btn ghost small" type="button" data-copy="%s">%s</button></div></div>'
        % (esc(_primary), esc(_primary), "Copy" if en else "کپی",
           esc(_secondary), esc(_secondary),
           "Copy" if en else "کپی"))
    return (
        '<div class="card delivery-card" style="margin:12px 0;padding:14px">'
        '<b>%s</b>'
        '<div class="grid2" style="align-items:end;margin-top:8px">'
        '<div><label>%s</label>'
        '<input type="text" readonly dir="ltr" value="%s"></div>'
        '<div style="display:flex;gap:8px;flex-wrap:wrap">'
        '<button class="btn ghost small" type="button" '
        'data-copy="%s">%s</button>%s</div></div>'
        '<label style="margin-top:10px">%s</label>'
        '<div class="grid2" style="align-items:end">'
        '<input type="text" readonly dir="ltr" value="%s">'
        '<div><button class="btn ghost small" type="button" '
        'data-copy="%s">%s</button></div></div>'
        '<p class="muted small">%s</p>%s</div>'
        % ("Subscription delivery" if en else "تحویل اشتراک به کاربر",
           "IP registration password" if en else "رمز ثبت IP",
           esc(password), esc(password),
           "Copy password" if en else "کپی رمز", regen,
           "Subscription link" if en else "لینک اشتراک",
           esc(sub_url), esc(sub_url),
           "Copy link" if en else "کپی لینک",
           "Give both to the user. They open the link, enter this "
           "password and press «Register my IP». A new password "
           "invalidates the old one." if en else
           "هر دو را به کاربر بدهید؛ لینک را باز می‌کند، این رمز را "
           "وارد می‌کند و «ثبت IP من» را می‌زند. ساخت رمز تازه، رمز "
           "قبلی را باطل می‌کند.", _dns_html))


def register_ip_form_html(req, token, current_ip, message="",
                          ok=False, user=None):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    note = ""
    if message:
        note = ('<p style="color:%s;margin:8px 0">%s</p>'
                % ("#22c55e" if ok else "#ef4444", esc(message)))
    ips = parse_registered_ips(user["registered_ip"]) if user else []
    cap = max(1, int(user["max_clients"] or 1)) if user else 1
    count_text = ("%d of %d IPs registered" % (len(ips), cap)
                  if en else "%d از %d IP ثبت شده" % (len(ips), cap))
    full = len(ips) >= cap and current_ip not in ips
    rows = ""
    for ip in ips:
        rows += (
            '<div style="display:flex;justify-content:space-between;'
            'align-items:center;gap:8px;margin:6px 0">'
            '<b class="mono" dir="ltr">%s</b>'
            '<button type="submit" name="ip_action" value="delete:%s" '
            'style="padding:7px 12px;border:1px solid currentColor;'
            'border-radius:10px;background:transparent;color:inherit;'
            'font:inherit;cursor:pointer">%s</button></div>'
            % (esc(ip), esc(ip), "Delete" if en else "حذف"))
    # Show every slot the cap allows, not only the filled ones: a
    # 2-client subscription with one IP registered must visibly
    # have a second, empty place for the other IP.
    remaining = max(0, cap - len(ips))
    for _ in range(min(remaining, 10)):
        rows += (
            '<div style="display:flex;justify-content:space-between;'
            'align-items:center;gap:8px;margin:6px 0;opacity:.65">'
            '<span>%s</span><span>%s</span></div>'
            % ("Empty IP slot" if en else "جای خالی IP",
               "—"))
    if remaining > 10:
        rows += '<p style="margin:6px 0">%s</p>' % (
            "%d more empty IP slots" % (remaining - 10) if en else
            "%d جای خالی IP دیگر" % (remaining - 10))
    if remaining:
        rows += '<p style="margin:6px 0">%s</p>' % (
            "You can register %d more IP(s)." % remaining if en else
            "می‌توانید %d IP دیگر ثبت کنید." % remaining)
    if not rows:
        rows = '<p style="margin:6px 0">%s</p>' % (
            "No IP registered yet." if en else
            "هنوز IP ثبت نشده است.")
    full_note = ""
    replace_button = ""
    if full and cap > 1:
        full_note = '<p style="color:#f59e0b;margin:8px 0">%s</p>' % (
            "Your IP limit is full. Delete one IP, or replace the "
            "oldest IP with your current IP." if en else
            "سقف IP شما پر است. یک IP را حذف کنید یا قدیمی‌ترین IP "
            "را با IP فعلی جایگزین کنید.")
        replace_button = (
            '<button type="submit" name="ip_action" value="replace" '
            'style="width:100%%;margin-top:8px;padding:12px;border:1px '
            'solid currentColor;border-radius:12px;font:inherit;'
            'font-weight:700;cursor:pointer;background:transparent;'
            'color:inherit">%s</button>'
            % ("Replace oldest IP with my current IP" if en else
               "جایگزینی قدیمی‌ترین IP با IP فعلی من"))
    elif full and cap == 1:
        full_note = '<p style="margin:8px 0">%s</p>' % (
            "Registering again replaces your previous IP." if en else
            "با ثبت دوباره، IP قبلی با IP فعلی جایگزین می‌شود.")
    return (
        '<form method="post" action="/sub/%s/register-ip" '
        'style="margin-top:16px;text-align:start">%s'
        '<p style="margin:8px 0"><b>%s</b></p>%s%s'
        '<label style="display:block;margin:12px 0 6px">%s: '
        '<b class="mono" dir="ltr">%s</b></label>'
        '<p style="margin:6px 0">%s</p>'
        '<input type="password" name="reg_password" dir="ltr" '
        'autocomplete="current-password" required placeholder="%s" '
        'style="width:100%%;padding:12px;border-radius:12px;'
        'border:1px solid currentColor;background:transparent;'
        'color:inherit;box-sizing:border-box">'
        '<button type="submit" name="ip_action" value="register" '
        'style="width:100%%;margin-top:10px;'
        'padding:13px;border:0;border-radius:12px;font:inherit;'
        'font-weight:700;cursor:pointer;background:#22d3ee;'
        'color:#04222b">%s</button>%s</form>'
        % (esc(token), note, esc(count_text), rows, full_note,
           "Your current IP" if en else "IP فعلی شما",
           esc(current_ip or "—"),
           "Enter the IP registration password you received from "
           "the seller." if en else
           "رمز ثبت IP را که از فروشنده گرفته‌ای وارد کن.",
           "Registration password" if en else "رمز ثبت IP",
           "Register my IP" if en else "ثبت IP من",
           replace_button))


def subscription_values(conn, user, reseller, req):
    node = get_logical_node(conn, user["node_id"])
    gateway = get_gateway(conn, node["gateway_id"]) if node else None
    now = int(time.time())
    status = user_status_key(user, now)
    if reseller is not None and status == "active":
        _wallet, _active = reseller_wallet_state(
            conn, reseller, now)
        if not _active:
            status = "disabled"
    dns, secondary_dns = gateway_dns_pair(gateway)
    configs = [dns] if dns else []
    portal = sub_portal_settings(conn)
    branding = master_branding(conn)
    return {
        "brand_name": (reseller["brand_name"] if reseller else "")
        or portal["title"] or "RMD PANEL",
        "portal_title": portal["title"],
        "logo": (reseller["sub_logo_data"] if reseller else "")
        or branding["logo"],
        "slogan": (reseller["sub_slogan"] if reseller else "")
        or branding["slogan"],
        "username": user["username"],
        "customer": user["customer"],
        "plan": plan_label(user["plan"],
                           getattr(req, "lang", "en")),
        "status": status,
        "usage": human_bytes(user["usage_bytes"]),
        "traffic_cap": human_bytes(user["traffic_cap_bytes"])
        if user["traffic_cap_bytes"] else "∞",
        "expires_at": fmt_ts(user["expires_at"])
        if user["expires_at"] else "—",
        "subscription_url": "",
        "configs": "\n".join(configs),
        "dns_servers": (dns + "\n" + secondary_dns)
        if dns else secondary_dns,
        "registered_ip": ", ".join(
            parse_registered_ips(user["registered_ip"])) or "—",
        "registration_password": "",
        "tenant_id": "",
        "node_name": "",
    }


def active_theme_id(conn, reseller):
    if reseller and reseller["active_theme_id"]:
        return reseller["active_theme_id"]
    return get_setting(conn, "active_sub_theme_id", "")


def active_theme_html(conn, reseller):
    theme_id = active_theme_id(conn, reseller)
    if not theme_id or theme_id.startswith("builtin:"):
        return ""
    row = conn.execute("SELECT * FROM sub_themes WHERE id=?",
                       (theme_id,)).fetchone()
    return row["html"] if row else ""


def subscription_page(req, conn, user, reseller, sample=False,
                      force_theme_id=None, embeddable=False,
                      sub_token="", reg_message="", reg_ok=False,
                      status=200):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    values = subscription_values(conn, user, reseller, req)
    theme_html = "" if force_theme_id else \
        active_theme_html(conn, reseller)
    if theme_html:
        body = render_theme_tokens(theme_html, values)
        # Every theme (built-in/custom/converted) gets the standard
        # IP-registration form with password + clear button.
        form_html = register_ip_form_html(
            req, sub_token or "sample", req.ip, reg_message, reg_ok,
            user=user)
        _dns_pair = values.get("dns_servers", "").split("\n")
        wrapped = ('<div style="max-width:520px;margin:16px auto;'
                   'padding:0 16px;font-family:Vazirmatn,Tahoma,'
                   'sans-serif">%s%s</div>'
                   % (form_html, _sub_guide_html(
                       en, _dns_pair[0] if _dns_pair else "",
                       _dns_pair[1] if len(_dns_pair) > 1 else "")))
        _ff = ("<style>@font-face{font-family:Vazirmatn;"
               "src:url(/assets/vazirmatn-var.woff2) "
               "format('woff2');font-display:swap}"
               ".guide-steps{list-style:none;margin:0;padding:0;"
               "display:grid;gap:12px}.guide-steps li{display:flex;"
               "gap:12px;align-items:flex-start}.guide-ico{flex:0 0 "
               "38px;width:38px;height:38px;border-radius:12px;"
               "display:grid;place-items:center;background:#22d3ee22;"
               "color:#0891b2}.guide-ico svg{width:20px;height:20px}"
               ".guide-steps b{display:block}.guide-note{border-radius:"
               "14px;padding:12px 14px;margin-top:14px;background:"
               "#22d3ee14}"
               ".device-guides{margin-top:16px}"
               ".device-dns{font-size:13.5px}"
               "details.device-guide{border:1px solid #22d3ee55;"
               "border-radius:14px;padding:4px 14px;margin-top:8px}"
               "details.device-guide summary{cursor:pointer;"
               "font-weight:700;padding:8px 0}"
               ".device-note{font-size:13px}</style>")
        if "</head>" in body.lower():
            _i = body.lower().rfind("</head>")
            body = body[:_i] + _ff + body[_i:]
        else:
            body = _ff + body
        if "</body>" in body.lower():
            idx = body.lower().rfind("</body>")
            body = body[:idx] + wrapped + body[idx:]
        else:
            body = body + wrapped
        return respond(
            req, status, body.encode("utf-8"),
            extra_headers=[("Content-Security-Policy",
                            "sandbox; default-src 'none'; "
                            "style-src 'unsafe-inline'; "
                            "img-src data:; font-src 'self' data:; "
                            "form-action 'self'")])
    # Built-in gallery family (or the default liquid-glass family),
    # personalized with the reseller brand/logo/slogan/neon.
    theme_key = force_theme_id or active_theme_id(conn, reseller)
    style = None
    if theme_key.startswith("builtin:"):
        theme = builtin_theme(theme_key.split(":", 1)[1])
        if theme is not None:
            style = theme["style"]
    if style is None:
        mode = (reseller["sub_theme_mode"]
                if reseller else "dark") or "dark"
        base = builtin_theme("liquid-glass-light" if mode == "light"
                             else "liquid-glass-dark")
        style = dict(base["style"])
        bg = normalize_neon_color(
            reseller["sub_bg_color"] if reseller else "")
        if bg:
            style["bg"] = bg
    return _subscription_rich_page(
        req, conn, user, reseller, values, style, sample, sub_token,
        reg_message, reg_ok, status, embeddable)

def handle_subscription(app, req, conn, token, host_reseller=None):
    if not sub_portal_settings(conn)["enabled"]:
        return json_respond(req, 404, {"status": "not_found"})
    if app.recent_failures(conn, "sub_view", req.ip, API_WINDOW) \
            >= API_MAX_FAILURES:
        return json_respond(req, 429, {"status": "rate_limited"})
    user = conn.execute(
        "SELECT * FROM node_users WHERE sub_token_hash=? "
        "AND sub_token_hash<>''",
        (node_secret_hash(token),)).fetchone()
    if user is None:
        app.record_attempt(conn, "sub_view", req.ip, False)
        conn.commit()
        return json_respond(req, 404, {"status": "not_found"})
    reseller = get_reseller(conn, user["reseller_id"]) \
        if user["reseller_id"] else None
    if host_reseller is not None and (
            reseller is None or reseller["id"] != host_reseller["id"]):
        # A custom domain only ever serves its own reseller's users.
        return json_respond(req, 404, {"status": "not_found"})
    return subscription_page(req, conn, user, reseller,
                             sub_token=token)


def handle_register_ip(app, req, conn, token, host_reseller=None):
    if not sub_portal_settings(conn)["enabled"]:
        return json_respond(req, 404, {"status": "not_found"})
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    if app.recent_failures(conn, "reg_ip", req.ip, API_WINDOW) \
            >= 10:
        return json_respond(req, 429, {"status": "rate_limited"})
    user = conn.execute(
        "SELECT * FROM node_users WHERE sub_token_hash=? "
        "AND sub_token_hash<>''",
        (node_secret_hash(token),)).fetchone()
    if user is None:
        app.record_attempt(conn, "reg_ip", req.ip, False)
        conn.commit()
        return json_respond(req, 404, {"status": "not_found"})
    reseller = get_reseller(conn, user["reseller_id"]) \
        if user["reseller_id"] else None
    if host_reseller is not None and (
            reseller is None or reseller["id"] != host_reseller["id"]):
        return json_respond(req, 404, {"status": "not_found"})
    password = req.form.get("reg_password") or ""
    expected = user["reg_password_hash"] or ""
    if not expected or not hmac.compare_digest(
            node_secret_hash(password), expected):
        app.record_attempt(conn, "reg_ip", req.ip, False)
        conn.commit()
        return subscription_page(
            req, conn, user, reseller, sub_token=token, status=403,
            reg_message=("Registration password is wrong." if en
                         else "رمز ثبت IP اشتباه است."))
    if user_status_key(user, app.now()) != "active" or (
            user["traffic_cap_bytes"]
            and int(user["usage_bytes"] or 0)
            >= int(user["traffic_cap_bytes"])):
        return subscription_page(
            req, conn, user, reseller, sub_token=token, status=403,
            reg_message=(
                "This subscription is not active." if en else
                "این اشتراک فعال نیست."))
    try:
        current_ip = str(ipaddress.ip_address(req.ip))
    except ValueError:
        return json_respond(req, 400, {"status": "invalid_ip"})
    # max_clients is the number of IPs this account may register.
    # Legacy 0 means one IP. Cap 1 replaces; larger caps never
    # silently drop an IP: the user deletes one or explicitly
    # replaces the oldest.
    ips = parse_registered_ips(user["registered_ip"])
    cap = max(1, int(user["max_clients"] or 1))
    action = (req.form.get("ip_action") or "register").strip()
    message = None
    if action.startswith("delete:"):
        delete_ip = action.split(":", 1)[1]
        if delete_ip not in ips:
            return subscription_page(
                req, conn, user, reseller, sub_token=token,
                reg_message=("That IP is not registered." if en else
                             "این IP ثبت نشده است."))
        ips = [ip for ip in ips if ip != delete_ip]
        message = ("IP %s was deleted." % delete_ip if en else
                   "IP %s حذف شد." % delete_ip)
    elif current_ip in ips:
        message = ("Your IP %s is already registered." % current_ip
                   if en else
                   "IP شما (%s) از قبل ثبت شده است." % current_ip)
    elif len(ips) < cap:
        ips.append(current_ip)
        message = ("Your IP %s was registered." % current_ip if en
                   else "IP شما (%s) ثبت شد." % current_ip)
    elif cap == 1 or action == "replace":
        ips = ips[1:] + [current_ip] if ips else [current_ip]
        message = ("Your IP %s was registered." % current_ip if en
                   else "IP شما (%s) ثبت شد." % current_ip)
    else:
        return subscription_page(
            req, conn, user, reseller, sub_token=token,
            reg_message=(
                "Your IP limit is full (%d of %d). Delete one IP or "
                "replace the oldest IP." % (len(ips), cap) if en else
                "سقف IP شما پر است (%d از %d). یک IP را حذف کنید یا "
                "قدیمی‌ترین IP را جایگزین کنید." % (len(ips), cap)))
    conn.execute(
        "UPDATE node_users SET registered_ip=?,updated_at=? WHERE id=?",
        (",".join(ips), app.now(), user["id"]))
    node = get_logical_node(conn, user["node_id"])
    if node is not None:
        bump_gateway_config(conn, node["gateway_id"], app.now())
        log_node_event(conn, node["gateway_id"], "user_ip_registered",
                       "user %s updated registered IPs" % user["username"],
                       app.now())
    conn.commit()
    user = conn.execute("SELECT * FROM node_users WHERE id=?",
                        (user["id"],)).fetchone()
    return subscription_page(
        req, conn, user, reseller, sub_token=token,
        reg_message=message, reg_ok=True)


def validate_logo_data(data_url):
    """(ok, error). PNG/JPEG/WebP data URLs only, magic-checked."""
    if not data_url:
        return True, ""
    match = re.match(
        r"^data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$",
        data_url.strip())
    if not match:
        return False, "Logo must be a PNG, JPEG or WebP image."
    try:
        raw = base64.b64decode(match.group(2), validate=True)
    except Exception:
        return False, "Logo data is not valid base64."
    if len(raw) > 200 * 1024:
        return False, "Logo must be at most 200 KB."
    kind = match.group(1)
    magic_ok = (
        (kind == "png" and raw.startswith(b"\x89PNG\r\n\x1a\n")) or
        (kind == "jpeg" and raw.startswith(b"\xff\xd8\xff")) or
        (kind == "webp" and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"))
    if not magic_ok:
        return False, "Logo content does not match its image type."
    return True, ""


def _doh_records(app, name, rtype):
    """DNS answers from a fixed DoH endpoint (SSRF-safe: the name is
    a validated hostname and only the fixed resolver is called).
    Tests inject cfg['dns_record_resolver'](name, type) -> [str]."""
    resolver = app.cfg.get("dns_record_resolver")
    if resolver is not None:
        # TXT values are case-sensitive tokens; hostnames are not.
        return [str(r).strip() if rtype == "TXT" else
                str(r).strip().rstrip(".").lower()
                for r in resolver(name, rtype) or []]
    if app.cfg.get("dns_txt_resolver") is not None:
        # Injected TXT resolver (tests): never fall through to the
        # real network for the other record types.
        if rtype == "TXT":
            return [str(r) for r in
                    app.cfg["dns_txt_resolver"](name) or []]
        return []
    url = ("https://cloudflare-dns.com/dns-query?name=%s&type=%s"
           % (urllib.parse.quote(name), rtype))
    request = urllib.request.Request(
        url, headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(request, timeout=8) as response:
        payload = json.loads(response.read(65536).decode("utf-8"))
    return [str(answer.get("data") or "").strip() if rtype == "TXT"
            else str(answer.get("data") or "").strip()
            .rstrip(".").lower()
            for answer in payload.get("Answer") or []]


def check_domain_txt(app, domain, expected_token):
    """TXT ownership check; see _doh_records for the SSRF boundary."""
    if not valid_domain(domain):
        return False
    records = _doh_records(app, "_rmd-verify." + domain, "TXT")
    return any(expected_token in record for record in records)


def check_domain_dns(app, domain):
    """Does the domain resolve to this panel? (ok, hint)

    True when its CNAME chain points at the panel domain, or its A
    records match the panel domain's A records. Private/reserved
    answers never count, so a domain aimed at an internal address
    is reported as not connected instead of being probed.
    """
    if not valid_domain(domain):
        return False, "invalid"
    target = panel_domain(app)
    cnames = _doh_records(app, domain, "CNAME")
    if target and target in cnames:
        return True, "cname"
    mine = set()
    for record in _doh_records(app, domain, "A"):
        try:
            if ipaddress.ip_address(record).is_global:
                mine.add(record)
        except Exception:
            continue
    if not mine:
        return False, "no-public-a"
    panel = set()
    for record in _doh_records(app, target, "A") if target else []:
        try:
            if ipaddress.ip_address(record).is_global:
                panel.add(record)
        except Exception:
            continue
    if mine & panel:
        return True, "a-match"
    return False, "a-mismatch"


def check_domain_tls(app, domain):
    """Best-effort TLS reachability on 443; private IPs are refused
    and the connection goes to the validated IP (SNI = domain), so
    DNS rebinding cannot redirect the probe inside. Automatic
    issuance is not possible from shared hosting here, so this only
    reports whether a valid certificate already answers."""
    checker = app.cfg.get("tls_checker")
    if checker is not None:
        return bool(checker(domain))
    if not valid_domain(domain):
        return False
    import socket
    import ssl
    infos = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
    targets = []
    for info in infos:
        ip = info[4][0]
        if ipaddress.ip_address(ip).is_global:
            targets.append(info)
    if not targets:
        return False
    context = ssl.create_default_context()
    family, socktype, proto, _, sockaddr = targets[0]
    with socket.socket(family, socktype, proto) as sock:
        sock.settimeout(5)
        sock.connect(sockaddr)
        with context.wrap_socket(sock, server_hostname=domain):
            return True


def _sample_user(conn, reseller):
    user = conn.execute(
        "SELECT * FROM node_users WHERE reseller_id=? ORDER BY rowid "
        "LIMIT 1", (reseller["id"] if reseller else "",)).fetchone()
    if user is not None:
        return user
    node = conn.execute("SELECT * FROM nodes ORDER BY rowid LIMIT 1"
                        ).fetchone()
    return {"id": "sample", "node_id": node["id"] if node else "",
            "customer": "Sample Customer", "username": "sample-user",
            "plan": "gaming", "registered_ip": "203.0.113.10",
            "traffic_cap_bytes": 50 * 1024 ** 3, "max_clients": 5,
            "expires_at": int(time.time()) + 30 * 86400, "enabled": 1,
            "reseller_id": reseller["id"] if reseller else "",
            "usage_bytes": 5 * 1024 ** 3, "last_client_count": 2}


def _theme_import_form(lang, action, scope_note=""):
    en = lang == "en"
    steps = [
        ("Bring an existing subscription template: an .html file, "
         "a .zip containing it, or a GitHub file link "
         "(github.com/owner/repo/blob/main/index.html). Only use "
         "templates you have the right to use; check its terms "
         "before putting it in a public repo." if en else
         "یک تم صفحه اشتراک موجود بیاورید: فایل HTML، فایل ZIP "
         "حاوی آن، یا لینک فایل در GitHub "
         "(github.com/owner/repo/blob/main/index.html). فقط تمی را "
         "استفاده کنید که حق استفاده‌اش را دارید؛ قبل از گذاشتن در "
         "شرایط استفاده از ریپوی عمومی را بررسی کنید."),
        ("Paste the HTML, upload the file, or paste the GitHub "
         "link below — one of the three is enough. Max 1 MB."
         if en else
         "HTML را بچسبانید، فایل را آپلود کنید یا لینک GitHub را "
         "بگذارید؛ یکی از این سه کافی است. حداکثر ۱ مگابایت."),
        ("Press Convert & preview. Template variables "
         "(user, traffic, expiry, configs...) are converted to "
         "RMD data (user, plan, traffic, expiry, DNS servers, "
         "subscription link, IP registration). External scripts "
         "and JavaScript are stripped and never run." if en else
         "«تبدیل و پیش‌نمایش» را بزنید. متغیرهای تم "
         "(کاربر، حجم، انقضا، کانفیگ‌ها...) به دادهٔ RMD تبدیل "
         "می‌شوند (کاربر، پلن، حجم، انقضا، DNSها، لینک اشتراک، "
         "ثبت IP). اسکریپت خارجی و جاوااسکریپت حذف می‌شود و هرگز "
         "اجرا نمی‌شود."),
        ("Check the preview with sample data first. Nothing is "
         "activated yet." if en else
         "اول پیش‌نمایش با دادهٔ نمونه را بررسی کنید؛ هنوز چیزی "
         "فعال نشده است."),
        ("Activate it from the imported list below when it looks "
         "right. You can always go back to an exclusive panel "
         "template." if en else
         "اگر درست بود از فهرست تم‌های واردشده فعالش کنید. هر وقت "
         "خواستید می‌توانید به تمپلیت اختصاصی پنل برگردید."),
    ]
    return (
        '<div class="card"><h2>%s</h2>'
        '<p class="muted small">%s</p><ol>%s</ol>'
        '<form method="post" action="%s">%%s'
        '<label>%s</label>'
        '<input type="text" name="theme_name" maxlength="80">'
        '<label>%s</label>'
        '<textarea name="theme_html" dir="ltr" rows="6" '
        'placeholder="&lt;html&gt;... {{ user.username }} ...">'
        '</textarea>'
        '<label>%s</label>'
        '<input type="file" accept=".zip,.html" '
        'onchange="var f=this.files[0];if(!f)return;'
        'var r=new FileReader();r.onload=function(){'
        'document.getElementById(\'theme-file-data\').value=r.result;};'
        'r.readAsDataURL(f);">'
        '<input type="hidden" name="theme_file_data" '
        'id="theme-file-data">'
        '<label>%s</label>'
        '<input type="url" name="theme_github_url" dir="ltr" '
        'placeholder="https://github.com/owner/repo/blob/main/'
        'index.html">'
        '<div class="form-foot"><button class="btn" type="submit">%s'
        '</button></div></form></div>'
        % ("Import a subscription template" if en else
           "وارد کردن تم صفحه اشتراک",
           scope_note or (
               "Converted templates are separate from the panel's "
               "exclusive templates." if en else
               "تم‌های تبدیل‌شده از تمپلیت‌های اختصاصی پنل جدا هستند."),
           "".join("<li>%s</li>" % esc(step) for step in steps),
           action,
           "Template name" if en else "نام تمپلیت",
           "1) Paste HTML" if en else "۱) چسباندن HTML",
           "2) Or ZIP/HTML file" if en else "۲) یا فایل ZIP/HTML",
           "3) Or GitHub link" if en else "۳) یا لینک GitHub",
           "Convert & preview" if en else "تبدیل و پیش‌نمایش"))


def _theme_tabs_html(lang, base, active):
    # Faoxima pattern: no top tabs; builtin/import are an accordion
    # under "Subscription themes" in the sidebar.
    return ""


def _fetch_github_theme(app, url):
    """Fetch a theme file from GitHub only (SSRF allowlist)."""
    fetcher = app.cfg.get("theme_fetcher")
    if fetcher is not None:
        return fetcher(url)
    parsed = urllib.parse.urlparse(url or "")
    if parsed.scheme != "https" or parsed.hostname not in (
            "github.com", "raw.githubusercontent.com"):
        raise ValueError("only github.com / raw.githubusercontent.com "
                         "HTTPS links are allowed")
    fetch_url = url
    if parsed.hostname == "github.com":
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) < 5 or parts[2] != "blob":
            raise ValueError("use a github.com/.../blob/... file link")
        fetch_url = ("https://raw.githubusercontent.com/%s/%s/%s/%s"
                     % (parts[0], parts[1], parts[3],
                        "/".join(parts[4:])))
    request = urllib.request.Request(
        fetch_url, headers={"User-Agent": "RMD-PANEL-theme-import"})

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers,
                             newurl):
            host = urllib.parse.urlparse(newurl).hostname
            if host not in ("github.com",
                            "raw.githubusercontent.com"):
                raise ValueError("redirect outside GitHub refused")
            return super().redirect_request(req, fp, code, msg,
                                            headers, newurl)

    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(request, timeout=10) as response:
        data = response.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("theme file is larger than 1 MB")
    return data


def _theme_html_from_import(app, req):
    """(html_text, error) from paste / ZIP-or-HTML file / GitHub."""
    pasted = (req.form.get("theme_html") or "").strip()
    if pasted:
        if len(pasted) > 1024 * 1024:
            return None, "Theme HTML is larger than 1 MB."
        return pasted, None
    file_data = (req.form.get("theme_file_data") or "").strip()
    if file_data:
        match = re.match(r"^data:[^;]*;base64,([A-Za-z0-9+/=]+)$",
                         file_data)
        if not match:
            return None, "Theme file data is not valid."
        try:
            raw = base64.b64decode(match.group(1), validate=True)
        except Exception:
            return None, "Theme file data is not valid base64."
        if len(raw) > 2 * 1024 * 1024:
            return None, "Theme file is larger than 2 MB."
        if raw[:2] == b"PK":
            import zipfile
            try:
                archive = zipfile.ZipFile(io.BytesIO(raw))
            except Exception:
                return None, "Theme ZIP is not readable."
            names = [n for n in archive.namelist()
                     if not n.endswith("/") and ".." not in n]
            if len(names) > 200:
                return None, "Theme ZIP has too many files."
            html_names = [n for n in names
                          if n.lower().endswith((".html", ".htm"))]
            if not html_names:
                return None, "Theme ZIP has no HTML file."
            html_names.sort(key=lambda n: (
                0 if n.lower().endswith(("index.html",
                                         "template.html")) else 1,
                len(n)))
            info = archive.getinfo(html_names[0])
            if info.file_size > 1024 * 1024:
                return None, "Theme HTML is larger than 1 MB."
            html_text = archive.read(html_names[0]).decode(
                "utf-8", "replace")
            css_parts = []
            for name in names:
                if name.lower().endswith(".css"):
                    css_info = archive.getinfo(name)
                    if css_info.file_size <= 256 * 1024:
                        css_parts.append(archive.read(name).decode(
                            "utf-8", "replace"))
            if css_parts:
                html_text += "<style>%s</style>" % "\n".join(css_parts)
            return html_text, None
        return raw.decode("utf-8", "replace"), None
    github_url = (req.form.get("theme_github_url") or "").strip()
    if github_url:
        try:
            data = _fetch_github_theme(app, github_url)
        except Exception as exc:
            return None, "GitHub import failed: %s" % exc
        if isinstance(data, str):
            return data, None
        return data.decode("utf-8", "replace"), None
    return None, "Paste HTML, choose a ZIP/HTML file, or give a " \
                 "GitHub link."


def _themes_list_html(lang, conn, owner_type, reseller_id, base,
                      csrf):
    en = lang == "en"
    themes = conn.execute(
        "SELECT * FROM sub_themes WHERE owner_type=? AND reseller_id=? "
        "ORDER BY rowid DESC", (owner_type, reseller_id)).fetchall()
    rows = []
    for theme in themes:
        tid = esc(theme["id"])
        rows.append(
            '<tr><td data-label="%s"><b>%s</b>'
            '<span class="sub">%s</span></td>'
            '<td class="actions-cell">%s</td></tr>'
            % ("Theme" if en else "تم",
               esc(theme["name"] or "theme"), fmt_ts(theme["created_at"]),
               dots_menu([
                   menu_link("%s/%s/preview" % (base, tid),
                             "Preview" if en else "پیش‌نمایش"),
                   menu_action(
                       csrf, "%s/%s/activate" % (base, tid),
                       "Activate" if en else "فعال‌سازی",
                       confirm=("Activate this theme?" if en else
                                "این تم فعال شود؟"),
                       confirm_ok="Activate" if en else "فعال‌سازی"),
                   menu_link("%s/%s/export" % (base, tid),
                             "Export RMD theme" if en else
                             "خروجی تم RMD"),
                   "",
                   menu_action(
                       csrf, "%s/%s/delete" % (base, tid),
                       "Delete" if en else "حذف", danger=True,
                       confirm=("Delete this theme?" if en else
                                "این تم حذف شود؟"),
                       confirm_ok="Delete" if en else "حذف"),
               ])))
    return (
        '<div class="card"><h2>%s</h2>%s'
        '<form method="post" action="%s/revert">%s'
        '<button class="btn ghost small" type="submit">%s</button>'
        '</form></div>'
        % ("Imported subscription templates" if en else
           "تم‌های واردشدهٔ صفحه اشتراک",
           ('<div class="table-wrap"><table class="responsive">'
            '<tbody>%s</tbody></table></div>' % "".join(rows))
           if rows else
           '<div class="empty">%s</div>' % (
               "No converted theme yet." if en else
               "هنوز تم تبدیل‌شده‌ای نیست."),
           base, csrf_field(csrf),
           "Back to exclusive templates" if en else
           "بازگشت به تمپلیت اختصاصی"))


def _handle_theme_import(app, req, conn, owner_type, reseller_id,
                         back_url, render_error):
    html_text, error = _theme_html_from_import(app, req)
    if error:
        return render_error(error)
    converted, report = convert_imported_subscription_theme(html_text)
    theme_id = str(uuid.uuid4())
    name = (req.form.get("theme_name") or "").strip()[:80] or "theme"
    conn.execute(
        "INSERT INTO sub_themes(id,owner_type,reseller_id,name,html,"
        "created_at) VALUES(?,?,?,?,?,?)",
        (theme_id, owner_type, reseller_id, name, converted,
         app.now()))
    conn.commit()
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    preview = render_theme_tokens(converted, {
        "brand_name": "Brand", "slogan": "Slogan",
        "username": "sample-user", "customer": "Customer",
        "plan": "Gaming", "status": "active", "usage": "5.0 GB",
        "traffic_cap": "50.0 GB", "expires_at": "2027-01-01",
        "subscription_url": "https://example.com/sub/sample",
        "configs": "dns.example.com", "dns_servers": "dns.example.com",
        "registered_ip": "203.0.113.10",
        "registration_password": "", "tenant_id": "tenant-a",
        "node_name": "Tenant A"})
    body = (
        '<div class="page-head"><h1>%s</h1></div>'
        '<div class="card"><p>%s</p><p class="muted small">%s: %s<br>'
        '%s: %s<br>%s: %s</p>'
        '<iframe sandbox title="preview" '
        'style="width:100%%;height:520px;border:1px solid '
        'var(--line2);border-radius:14px;background:#fff" '
        'srcdoc="%s"></iframe>'
        '<p><a class="btn ghost" href="%s">%s</a></p></div>'
        % ("Theme converted" if en else "تم تبدیل شد",
           "Preview with sample data. Activate it from the theme "
           "list when it looks right." if en else
           "پیش‌نمایش با دادهٔ نمونه. اگر درست بود از فهرست تم‌ها "
           "فعالش کنید.",
           "Mapped variables" if en else "متغیرهای نگاشت‌شده",
           esc(", ".join(report["mapped"]) or "—"),
           "Removed (unsafe/JS)" if en else "حذف‌شده (ناامن/JS)",
           esc(", ".join(report["removed"]) or "—"),
           "Unknown variables dropped" if en else
           "متغیرهای ناشناختهٔ حذف‌شده",
           esc(", ".join(report["unknown_variables"]) or "—"),
           esc(preview), back_url,
           "Back to themes" if en else "بازگشت به تم‌ها"))
    return body


def _admin_reseller_themes_html(lang, conn, csrf):
    en = lang == "en"
    themes = conn.execute(
        "SELECT t.*, r.username AS reseller_username, "
        "r.active_theme_id AS reseller_active FROM sub_themes t "
        "LEFT JOIN resellers r ON r.id=t.reseller_id "
        "WHERE t.owner_type='reseller' ORDER BY t.rowid DESC"
    ).fetchall()
    rows = []
    for theme in themes:
        tid = esc(theme["id"])
        active = theme["reseller_active"] == theme["id"]
        rows.append(
            '<tr><td data-label="%s"><b>%s</b>'
            '<span class="sub">%s · %s</span></td>'
            '<td class="actions-cell">%s</td></tr>'
            % ("Theme" if en else "تم", esc(theme["name"] or "theme"),
               esc(theme["reseller_username"] or "—"),
               ("active" if en else "فعال") if active else
               ("inactive" if en else "غیرفعال"),
               dots_menu([
                   menu_link("/admin/themes/reseller/%s/preview" % tid,
                             "Preview" if en else "پیش‌نمایش"),
                   menu_action(
                       csrf, "/admin/themes/reseller/%s/disable" % tid,
                       "Disable" if en else "غیرفعال‌کردن"),
                   "",
                   menu_action(
                       csrf, "/admin/themes/reseller/%s/delete" % tid,
                       "Delete" if en else "حذف", danger=True,
                       confirm=("Delete this reseller theme?" if en
                                else "تم این نماینده حذف شود؟"),
                       confirm_ok="Delete" if en else "حذف"),
               ])))
    return (
        '<div class="card"><h2>%s</h2>%s</div>'
        % ("Reseller custom themes" if en else
           "تم‌های سفارشی نماینده‌ها",
           ('<div class="table-wrap"><table class="responsive">'
            '<tbody>%s</tbody></table></div>' % "".join(rows))
           if rows else
           '<div class="empty">%s</div>' % (
               "No reseller custom theme yet." if en else
               "هنوز تم سفارشی نماینده‌ای نیست.")))


def _builtin_preview(req, conn, reseller, key):
    theme = builtin_theme(key)
    if theme is None:
        return json_respond(req, 404, {"status": "not_found"})
    # Render through the real subscription page with this theme forced.
    return subscription_page(req, conn, _sample_user(conn, reseller),
                             reseller, sample=True,
                             force_theme_id="builtin:" + key,
                             embeddable=True)


def handle_admin_themes(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    csrf = req.csrf_token()
    if req.method == "POST":
        result = _handle_theme_import(
            app, req, conn, "admin", "", "/admin/themes?tab=import",
            lambda msg: _nodes_error(req, msg))
        if isinstance(result, tuple):
            return result
        return respond(req, 200, page(
            req, "Themes" if en else "تم‌ها", result, authed=True,
            csrf=csrf))
    tab = req.query.get("tab", "builtin")
    if tab not in ("builtin", "import"):
        tab = "builtin"
    if tab == "builtin":
        content = _gallery_html(
            lang, "/admin/themes", csrf,
            get_setting(conn, "active_sub_theme_id", ""),
            resellers=conn.execute(
                "SELECT * FROM resellers ORDER BY rowid").fetchall())
    else:
        content = (
            _theme_import_form(
                lang, "/admin/themes",
                scope_note=(
                    "As admin you choose the scope after converting: "
                    "activate for the whole panel, or assign a "
                    "template to one reseller only (exclusive tab). "
                    "Resellers can also import their own."
                    if en else
                    "به‌عنوان مدیر بعد از تبدیل محدوده را انتخاب "
                    "می‌کنید: فعال‌سازی برای کل پنل، یا اختصاص تم به "
                    "فقط یک نماینده (تب اختصاصی). نماینده‌ها هم "
                    "می‌توانند تم خودشان را وارد کنند."))
            % csrf_field(csrf)
            + _themes_list_html(lang, conn, "admin", "",
                                "/admin/themes", csrf)
            + _admin_reseller_themes_html(lang, conn, csrf))
    body = (
        '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div></div>'
        % ("Subscription templates" if en else "تمپلیت‌های اشتراک",
           "Exclusive panel templates, or import a subscription "
           "template and convert it." if en else
           "تمپلیت‌های اختصاصی پنل، یا واردکردن و تبدیل تم "
           "صفحه اشتراک موجود.")
        + _theme_tabs_html(lang, "/admin/themes", tab) + content)
    return respond(req, 200, page(
        req, "Themes" if en else "تم‌ها", body, authed=True,
        csrf=csrf))


def handle_admin_theme_action(app, req, conn, theme_id, action):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    if theme_id == "revert" and action == "revert":
        set_setting(conn, "active_sub_theme_id", "")
        conn.commit()
        return redirect(req, "/admin/themes?tab=builtin")
    theme = conn.execute(
        "SELECT * FROM sub_themes WHERE id=? AND owner_type='admin'",
        (theme_id,)).fetchone()
    if theme is None:
        return _nodes_error(req, "Theme not found." if en else
                           "تم پیدا نشد.", status=404)
    if action == "preview":
        values = {"brand_name": "RMD PANEL", "slogan": "",
                  "username": "sample-user", "customer": "Customer",
                  "plan": "Gaming", "status": "active",
                  "usage": "5.0 GB", "traffic_cap": "50.0 GB",
                  "expires_at": "2027-01-01", "subscription_url": "",
                  "configs": "dns.example.com", "dns_servers": "dns.example.com",
                  "registered_ip": "203.0.113.10",
                  "registration_password": "", "tenant_id": "tenant-a",
                  "node_name": "Tenant A"}
        return respond(
            req, 200,
            render_theme_tokens(theme["html"], values).encode("utf-8"),
            extra_headers=[("Content-Security-Policy",
                            "sandbox; default-src 'none'; "
                            "style-src 'unsafe-inline'; "
                            "img-src data:; font-src 'self' data:; "
                            "form-action 'self'")])
    if action == "activate":
        set_setting(conn, "active_sub_theme_id", theme_id)
        conn.commit()
        return redirect(req, "/admin/themes?tab=import")
    if action == "export":
        payload = json.dumps(
            {"format": "RMD-THEME-1", "name": theme["name"],
             "tokens": list(SUB_THEME_TOKENS), "html": theme["html"]},
            ensure_ascii=False).encode("utf-8")
        return respond(
            req, 200, payload, "application/json; charset=utf-8",
            extra_headers=[("Content-Disposition",
                            'attachment; filename="rmd-theme.json"')])
    if action == "delete":
        if get_setting(conn, "active_sub_theme_id", "") == theme_id:
            set_setting(conn, "active_sub_theme_id", "")
        conn.execute("DELETE FROM sub_themes WHERE id=?", (theme_id,))
        conn.commit()
        return redirect(req, "/admin/themes?tab=import")
    return _nodes_error(req, "Invalid action.", status=404)


def handle_reseller_themes(app, req, conn, reseller):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    csrf = req.csrf_token()
    if req.method == "POST":
        if reseller["sub_locked"]:
            return _reseller_user_error(
                req, reseller,
                "Your subscription theme is locked by the admin."
                if en else
                "تم اشتراک شما توسط مدیر قفل شده است.")
        result = _handle_theme_import(
            app, req, conn, "reseller", reseller["id"],
            "/reseller/themes?tab=import",
            lambda msg: _reseller_user_error(req, reseller, msg))
        if isinstance(result, tuple):
            return result
        return respond(req, 200, reseller_page(
            req, reseller, "Themes" if en else "تم‌ها", result,
            csrf=csrf))
    tab = req.query.get("tab", "builtin")
    if tab not in ("builtin", "import"):
        tab = "builtin"
    locked = ('<div class="alert warn">%s</div>' % (
        "Your subscription theme is locked by the admin." if en
        else "تم اشتراک شما توسط مدیر قفل شده است.")
        if reseller["sub_locked"] else "")
    if tab == "builtin":
        content = _gallery_html(lang, "/reseller/themes", csrf,
                                reseller["active_theme_id"])
    else:
        content = (
            _theme_import_form(
                lang, "/reseller/themes",
                scope_note=(
                    "Imported templates apply only to your users; "
                    "other resellers and the panel default are not "
                    "affected." if en else
                    "تم واردشده فقط روی کاربران شما اعمال می‌شود؛ "
                    "نماینده‌های دیگر و پیش‌فرض پنل دست نمی‌خورند."))
            % csrf_field(csrf)
            + _themes_list_html(lang, conn, "reseller",
                                reseller["id"], "/reseller/themes",
                                csrf))
    body = (
        '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div></div>'
        % ("My subscription templates" if en else
           "تمپلیت‌های اشتراک من",
           "Exclusive panel templates, or import a subscription "
           "template for your users only." if en else
           "تمپلیت‌های اختصاصی پنل، یا واردکردن تم صفحه اشتراک "
           "فقط برای کاربران شما.")
        + _theme_tabs_html(lang, "/reseller/themes", tab)
        + locked + content)
    return respond(req, 200, reseller_page(
        req, reseller, "Themes" if en else "تم‌ها", body, csrf=csrf))


def handle_reseller_theme_action(app, req, conn, reseller, theme_id,
                                 action):
    if theme_id == "revert" and action == "revert":
        if reseller["sub_locked"]:
            return _reseller_user_error(
                req, reseller,
                "Your subscription theme is locked by the admin.")
        conn.execute("UPDATE resellers SET active_theme_id='' "
                     "WHERE id=?", (reseller["id"],))
        conn.commit()
        return redirect(req, "/reseller/themes?tab=builtin")
    theme = conn.execute(
        "SELECT * FROM sub_themes WHERE id=? AND owner_type='reseller' "
        "AND reseller_id=?", (theme_id, reseller["id"])).fetchone()
    if theme is None:
        return _reseller_user_error(req, reseller, "Theme not found.",
                                    status=404)
    if action == "preview":
        user = _sample_user(conn, reseller)
        values = subscription_values(conn, user, reseller, req)
        return respond(
            req, 200,
            render_theme_tokens(theme["html"], values).encode("utf-8"),
            extra_headers=[("Content-Security-Policy",
                            "sandbox; default-src 'none'; "
                            "style-src 'unsafe-inline'; "
                            "img-src data:; font-src 'self' data:; "
                            "form-action 'self'")])
    if reseller["sub_locked"] and action in ("activate", "delete"):
        return _reseller_user_error(
            req, reseller,
            "Your subscription theme is locked by the admin.")
    if action == "activate":
        conn.execute("UPDATE resellers SET active_theme_id=? WHERE id=?",
                     (theme_id, reseller["id"]))
        conn.commit()
        return redirect(req, "/reseller/themes?tab=import")
    if action == "export":
        payload = json.dumps(
            {"format": "RMD-THEME-1", "name": theme["name"],
             "tokens": list(SUB_THEME_TOKENS), "html": theme["html"]},
            ensure_ascii=False).encode("utf-8")
        return respond(
            req, 200, payload, "application/json; charset=utf-8",
            extra_headers=[("Content-Disposition",
                            'attachment; filename="rmd-theme.json"')])
    if action == "delete":
        if reseller["active_theme_id"] == theme_id:
            conn.execute(
                "UPDATE resellers SET active_theme_id='' WHERE id=?",
                (reseller["id"],))
        conn.execute("DELETE FROM sub_themes WHERE id=?", (theme_id,))
        conn.commit()
        return redirect(req, "/reseller/themes?tab=import")
    return _reseller_user_error(req, reseller, "Invalid action.",
                                status=404)


# --- node API (connect host only; outbound from the gateway) --------------

def _node_int_field(data, name, maximum=10 ** 15):
    value = data.get(name)
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int) and 0 <= value <= maximum:
        return value
    if isinstance(value, str) and value.strip().isdigit() \
            and int(value.strip()) <= maximum:
        return int(value.strip())
    return "invalid"


def parse_node_fields(req):
    """Join/heartbeat JSON fields, or None when malformed.

    An empty heartbeat body is fine ({}); a non-object body is not.
    """
    data = req.json_body
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return None
    fields = {}
    for name, aliases in (
            ("join_code", ("join_code",)),
            ("gateway_id", ("gateway_id", "node_id")),
            ("instance_id", ("instance_id", "instance")),
            ("domain", ("domain",)),
            # The Go agent reports public_ip/bind_ip, not server_ip.
            ("server_ip", ("server_ip", "public_ip", "bind_ip", "ip")),
            ("version", ("version", "node_version")),
            ("arch", ("arch",)),
            ("reported_status",
             ("reported_status", "status", "state"))):
        value = ""
        for alias in aliases:
            raw = data.get(alias)
            if raw is None:
                continue
            if not isinstance(raw, str) or len(raw) > 512:
                return None
            if raw.strip():
                value = raw.strip()
                break
        fields[name] = value
    fields["domain"] = normalize_domain(fields["domain"])
    fields["server_ip"] = normalize_ip(fields["server_ip"])
    fields["version"] = fields["version"][:64]
    fields["arch"] = fields["arch"] \
        if fields["arch"] in ("amd64", "arm64") else ""
    fields["reported_status"] = fields["reported_status"][:64]
    for name in ("client_count", "traffic_bytes", "rx_bytes", "tx_bytes"):
        value = _node_int_field(data, name)
        if value == "invalid":
            return None
        fields[name] = value
    usage = fields["traffic_bytes"]
    if usage is None and fields["rx_bytes"] is not None \
            and fields["tx_bytes"] is not None:
        usage = fields["rx_bytes"] + fields["tx_bytes"]
    # Go agent shape: usage{bytes_sent,bytes_recv,cpu_percent,
    # mem_percent,uptime_sec,...} nested, not top-level fields.
    agent_usage = data.get("usage")
    if agent_usage is not None and not isinstance(agent_usage, dict):
        return None
    agent_usage = agent_usage or {}
    if usage is None:
        sent = _node_int_field(agent_usage, "bytes_sent")
        recv = _node_int_field(agent_usage, "bytes_recv")
        if sent == "invalid" or recv == "invalid":
            return None
        if sent is not None and recv is not None:
            usage = sent + recv
    fields["usage_bytes"] = usage
    fields["_agent_usage"] = agent_usage
    # Node usage stats for the advanced dashboard; validated like
    # every other heartbeat number, unknown keys ignored.
    stats = {}
    for name in ("dns_queries", "access_denied", "rate_limited",
                 "active_relays", "total_relays", "cache_items",
                 "cache_hits", "cache_misses", "goroutines",
                 "bytes_sent", "bytes_recv"):
        value = _node_int_field(agent_usage, name)
        if value == "invalid":
            return None
        if value is not None:
            stats[name] = value
    for name in ("mem_used_mb", "mem_total_mb", "mem_percent",
                 "cpu_percent"):
        value = agent_usage.get(name)
        if value is None or isinstance(value, bool):
            continue
        if not isinstance(value, (int, float)) \
                or not 0 <= value <= 10 ** 9:
            return None
        stats[name] = float(value)
    fields["stats"] = stats
    # Optional per-logical-node usage: [{node_id|tenant_id,
    # client_count, traffic_bytes}]. Unknown ids are ignored later.
    node_usage = []
    raw_usage = data.get("nodes_usage")
    if raw_usage is not None:
        if not isinstance(raw_usage, list) or len(raw_usage) > 200:
            return None
        for item in raw_usage:
            if not isinstance(item, dict):
                return None
            entry = {}
            for key in ("node_id", "tenant_id"):
                raw = item.get(key)
                if raw is not None and (not isinstance(raw, str)
                                        or len(raw) > 128):
                    return None
                entry[key] = (raw or "").strip()
            for key in ("client_count", "traffic_bytes"):
                value = _node_int_field(item, key)
                if value == "invalid":
                    return None
                entry[key] = value
            node_usage.append(entry)
    # Go agent shape: tenants[{tenant_id,clients,traffic_used_bytes,
    # client_usage[{id,traffic_used_bytes}]}].
    agent_users_usage = []
    raw_tenants = data.get("tenants")
    if raw_tenants is not None:
        if not isinstance(raw_tenants, list) \
                or len(raw_tenants) > 200:
            return None
        for item in raw_tenants:
            if not isinstance(item, dict):
                return None
            tenant_id = item.get("tenant_id") or ""
            if not isinstance(tenant_id, str) or len(tenant_id) > 128:
                return None
            clients = _node_int_field(item, "clients")
            traffic = _node_int_field(item, "traffic_used_bytes")
            if clients == "invalid" or traffic == "invalid":
                return None
            node_usage.append({
                "node_id": "", "tenant_id": tenant_id.strip(),
                "client_count": clients, "traffic_bytes": traffic})
            raw_clients = item.get("client_usage")
            if raw_clients is None:
                continue
            if not isinstance(raw_clients, list) \
                    or len(raw_clients) > 500:
                return None
            for client in raw_clients:
                if not isinstance(client, dict):
                    return None
                client_id = client.get("id") or ""
                if not isinstance(client_id, str) \
                        or len(client_id) > 128:
                    return None
                used = _node_int_field(client, "traffic_used_bytes")
                if used == "invalid":
                    return None
                raw_ips = client.get("allowed_ips")
                allowed_ips = None
                if raw_ips is not None:
                    if not isinstance(raw_ips, list) \
                            or len(raw_ips) > 16 or any(
                                not isinstance(v, str)
                                or len(v) > 64 for v in raw_ips):
                        return None
                    allowed_ips = parse_registered_ips(
                        ",".join(raw_ips))
                agent_users_usage.append({
                    "user_id": client_id.strip(), "username": "",
                    "client_count": None, "traffic_bytes": used,
                    "allowed_ips": allowed_ips})
    fields["nodes_usage"] = node_usage
    if fields["client_count"] is None and node_usage:
        counts = [e["client_count"] for e in node_usage
                  if e["client_count"] is not None]
        if counts:
            fields["client_count"] = sum(counts)
    # Health / error reporting + applied config version (stale check).
    health = data.get("health")
    if health is not None and not isinstance(health, dict):
        return None
    health = health or {}
    health_status = health.get(
        "status", health.get("state", data.get("health_status", "")))
    health_message = health.get("message", "")
    error = data.get("error", data.get(
        "last_error", health.get("last_error")))
    for value in (health_status, health_message):
        if value is not None and (not isinstance(value, str)
                                  or len(value) > 512):
            return None
    if error is not None and (not isinstance(error, str)
                              or len(error) > 1024):
        return None
    fields["health_status"] = (health_status or "").strip()[:64]
    fields["health_message"] = (health_message or "").strip()[:512]
    # None = not reported (keep), "" = explicitly cleared.
    fields["error"] = None if error is None else error.strip()[:1024]
    for name, aliases in (("cpu_percent", ("cpu_percent",)),
                          ("memory_percent",
                           ("memory_percent", "mem_percent")),
                          ("disk_percent", ("disk_percent",))):
        value = None
        for alias in aliases:
            value = health.get(alias, data.get(
                alias, fields["_agent_usage"].get(alias)))
            if value is not None:
                break
        if value is None or isinstance(value, bool):
            fields[name] = None
        elif isinstance(value, (int, float)) and 0 <= value <= 100:
            fields[name] = float(value)
        else:
            return None
    uptime_raw = health.get("uptime_seconds", health.get(
        "uptime_sec", data.get("uptime_seconds", data.get(
            "uptime_sec", fields["_agent_usage"].get("uptime_sec")))))
    uptime = _node_int_field(
        {"uptime_seconds": uptime_raw}, "uptime_seconds")
    if uptime == "invalid":
        return None
    fields["uptime_seconds"] = uptime
    applied = _node_int_field(data, "applied_config_version")
    if applied == "invalid":
        return None
    if applied is None:
        # Go agent: config_version in the heartbeat request is the
        # last successfully applied snapshot version.
        applied = _node_int_field(data, "config_version")
        if applied == "invalid":
            return None
    fields["applied_config_version"] = applied
    disk_free = fields["_agent_usage"].get(
        "disk_free_mb", data.get("disk_free_mb"))
    if disk_free is None or isinstance(disk_free, bool):
        fields["disk_free_mb"] = None
    elif isinstance(disk_free, (int, float)) and \
            0 <= disk_free <= 10 ** 9:
        fields["disk_free_mb"] = float(disk_free)
    else:
        return None
    update_status = data.get(
        "update_status", fields["_agent_usage"].get("update_status",
                                                   ""))
    if update_status is None:
        update_status = ""
    if not isinstance(update_status, str) or \
            len(update_status) > 128:
        return None
    fields["update_status"] = update_status.strip()[:128]
    del fields["_agent_usage"]
    users_usage = []
    raw_users = data.get("users_usage")
    if raw_users is not None:
        if not isinstance(raw_users, list) or len(raw_users) > 500:
            return None
        for item in raw_users:
            if not isinstance(item, dict):
                return None
            entry = {}
            for key in ("user_id", "username"):
                raw = item.get(key)
                if raw is not None and (not isinstance(raw, str)
                                        or len(raw) > 128):
                    return None
                entry[key] = (raw or "").strip()
            for key in ("client_count", "traffic_bytes"):
                value = _node_int_field(item, key)
                if value == "invalid":
                    return None
                entry[key] = value
            users_usage.append(entry)
    fields["users_usage"] = users_usage + agent_users_usage
    return fields


def _node_rate_limited(app, req, conn, kind):
    return app.recent_failures(conn, kind, req.ip, API_WINDOW) \
        >= API_MAX_FAILURES


def _record_gateway_report(conn, gateway, fields, now):
    """Store reported identity/usage/health/error from join/heartbeat."""
    conn.execute(
        "UPDATE gateways SET last_heartbeat_at=?,"
        "domain=CASE WHEN ?<>'' THEN ? ELSE domain END,"
        "server_ip=CASE WHEN ?<>'' THEN ? ELSE server_ip END,"
        "last_reported_domain=CASE WHEN ?<>'' THEN ? "
        "ELSE last_reported_domain END,"
        "last_reported_ip=CASE WHEN ?<>'' THEN ? ELSE last_reported_ip END,"
        "version=CASE WHEN ?<>'' THEN ? ELSE version END,"
        "arch=CASE WHEN ?<>'' THEN ? ELSE arch END,"
        "last_client_count=COALESCE(?,last_client_count),"
        "usage_bytes=COALESCE(?,usage_bytes),"
        "last_reported_status=CASE WHEN ?<>'' THEN ? "
        "ELSE last_reported_status END,"
        "last_health_status=CASE WHEN ?<>'' THEN ? "
        "ELSE last_health_status END,"
        "last_health_message=CASE WHEN ?<>'' THEN ? "
        "ELSE last_health_message END,"
        "cpu_percent=COALESCE(?,cpu_percent),"
        "memory_percent=COALESCE(?,memory_percent),"
        "disk_percent=COALESCE(?,disk_percent),"
        "disk_free_mb=COALESCE(?,disk_free_mb),"
        "update_status=CASE WHEN ?<>'' THEN ? "
        "ELSE update_status END,"
        "uptime_seconds=COALESCE(?,uptime_seconds),"
        "last_applied_config_version=COALESCE("
        "?,last_applied_config_version),"
        "stats_json=CASE WHEN ?<>'' THEN ? ELSE stats_json END,"
        "updated_at=? WHERE id=?",
        (now,
         fields["domain"], fields["domain"],
         fields["server_ip"], fields["server_ip"],
         fields["domain"], fields["domain"],
         fields["server_ip"], fields["server_ip"],
         fields["version"], fields["version"],
         fields.get("arch", ""), fields.get("arch", ""),
         fields["client_count"], fields["usage_bytes"],
         fields["reported_status"], fields["reported_status"],
         fields["health_status"], fields["health_status"],
         fields["health_message"], fields["health_message"],
         fields["cpu_percent"], fields["memory_percent"],
         fields.get("disk_percent"), fields.get("disk_free_mb"),
         fields.get("update_status", ""),
         fields.get("update_status", ""),
         fields["uptime_seconds"], fields["applied_config_version"],
         json.dumps(fields.get("stats") or {})
         if fields.get("stats") else "",
         json.dumps(fields.get("stats") or {})
         if fields.get("stats") else "",
         now, gateway["id"]))
    if fields["error"] is not None:
        if fields["error"]:
            if fields["error"] != (gateway["last_error"] or ""):
                log_node_event(conn, gateway["id"], "heartbeat_error",
                               fields["error"], req_ip_of(fields), now)
            conn.execute(
                "UPDATE gateways SET last_error=?,last_error_at=? "
                "WHERE id=?", (fields["error"], now, gateway["id"]))
        else:
            conn.execute(
                "UPDATE gateways SET last_error='',last_error_at=NULL "
                "WHERE id=?", (gateway["id"],))
    if fields["health_status"] and \
            fields["health_status"] != (gateway["last_health_status"]
                                        or ""):
        log_node_event(conn, gateway["id"], "health_changed",
                       fields["health_status"], req_ip_of(fields), now)


def req_ip_of(fields):
    return fields.get("_ip", "")


def handle_api_node_join(app, req, conn):
    fields = parse_node_fields(req)
    if fields is None or not fields["join_code"] \
            or not fields["instance_id"]:
        return api_error(req, 400, "bad_request", app=app)
    fields["_ip"] = req.ip
    binding_error = validate_reported_binding(req, app, fields)
    if binding_error:
        return binding_error
    if _node_rate_limited(app, req, conn, "node_join"):
        return api_error(req, 429, "rate_limited", app=app)
    now = app.now()
    row = conn.execute(
        "SELECT c.*, g.enabled AS gateway_enabled FROM gateway_join_codes c "
        "JOIN gateways g ON g.id=c.gateway_id WHERE c.code_hash=?",
        (node_secret_hash(fields["join_code"]),)).fetchone()
    if row is None or row["revoked_at"]:
        app.record_attempt(conn, "node_join", req.ip, False)
        conn.commit()
        return api_error(req, 403, "invalid_join_code", app=app)
    if row["used_at"]:
        # Idempotent retry: the same code + same instance after a
        # lost join response returns the same provisional credential
        # (or the undelivered final one once approved). A different
        # instance replaying the code is a duplicate.
        gateway = get_gateway(conn, row["gateway_id"])
        if gateway is not None \
                and gateway["instance_id"] == fields["instance_id"]:
            approval = gateway["approval_status"] or "awaiting_join"
            credential = None
            status = None
            if approval == "pending_approval":
                credential = decrypt_secret(
                    app, gateway["provisional_credential_enc"])
                status = "pending_approval"
            elif approval == "approved" \
                    and gateway["pending_credential_enc"]:
                credential = decrypt_secret(
                    app, gateway["pending_credential_enc"])
                status = "approved"
            if credential and status:
                _record_gateway_report(conn, gateway, fields, now)
                app.clear_attempts(conn, [("node_join", req.ip, "")])
                conn.commit()
                gateway = get_gateway(conn, row["gateway_id"])
                config = gateway_config(conn, gateway, now)
                enabled = status == "approved" \
                    and bool(gateway["enabled"])
                return json_respond(req, 200, {
                    "status": status,
                    "code": status,
                    "gateway_id": gateway["id"],
                    "node_id": gateway["id"],
                    "name": gateway["name"],
                    "approval_status": approval,
                    "enabled": enabled,
                    "service_active": enabled,
                    "credential": credential,
                    "credential_type": "bearer",
                    "credential_state": "provisional"
                    if status == "pending_approval" else "final",
                    "public_ip": gateway["server_ip"] or "",
                    "domain": gateway["domain"] or "",
                    "heartbeat_interval_seconds":
                        NODE_HEARTBEAT_INTERVAL_SECONDS,
                    "heartbeat_interval_sec":
                        NODE_HEARTBEAT_INTERVAL_SECONDS,
                    "config_version": config["config_version"],
                    "config": config,
                    "server_time": now,
                })
        app.record_attempt(conn, "node_join", req.ip, False)
        conn.commit()
        return api_error(req, 409, "join_code_used", app=app)
    if int(row["expires_at"]) <= now:
        app.record_attempt(conn, "node_join", req.ip, False)
        conn.commit()
        return api_error(req, 403, "join_code_expired", app=app)
    if not row["gateway_enabled"]:
        # Valid code, disabled gateway: do not consume the code, so it
        # still works after re-enabling (inside its TTL).
        return api_error(req, 403, "gateway_disabled", app=app,
                         extra={"gateway_id": row["gateway_id"],
                                "enabled": False})
    cursor = conn.execute(
        "UPDATE gateway_join_codes SET used_at=? WHERE id=? "
        "AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?",
        (now, row["id"], now))
    if cursor.rowcount == 0:
        conn.rollback()
        return api_error(req, 409, "join_code_used", app=app)
    # Joining only requests approval: a provisional credential that
    # can poll heartbeat, no user/plan/routing config and no end-user
    # service until the master approves the reported instance.
    provisional = new_gateway_credential()
    conn.execute(
        "UPDATE gateways SET provisional_credential_hash=?,"
        "provisional_credential_enc=?,"
        "pending_credential_enc='',approval_status='pending_approval',"
        "join_requested_at=?,approved_at=NULL,rejected_at=NULL,"
        "instance_id=?,joined_at=COALESCE(joined_at,?),"
        "config_version=config_version+1,updated_at=? WHERE id=?",
        (node_secret_hash(provisional),
         encrypt_secret(app, provisional), now, fields["instance_id"],
         now, now, row["gateway_id"]))
    gateway = get_gateway(conn, row["gateway_id"])
    _record_gateway_report(conn, gateway, fields, now)
    log_node_event(
        conn, row["gateway_id"], "join_requested",
        "instance=%s domain=%s ip=%s version=%s" % (
            fields["instance_id"], fields["domain"] or "-",
            fields["server_ip"] or "-", fields["version"] or "-"),
        req.ip, now)
    app.clear_attempts(conn, [("node_join", req.ip, "")])
    app.record_attempt(conn, "node_join", req.ip, True)
    conn.commit()
    gateway = get_gateway(conn, row["gateway_id"])
    config = gateway_config(conn, gateway, now)
    return json_respond(req, 200, {
        "status": "pending_approval",
        "code": "pending_approval",
        "gateway_id": gateway["id"],
        # Alias the Go agent parses (JoinResponse.node_id).
        "node_id": gateway["id"],
        "name": gateway["name"],
        "approval_status": "pending_approval",
        "enabled": False,
        "service_active": False,
        "credential": provisional,
        "credential_type": "bearer",
        "credential_state": "provisional",
        "public_ip": gateway["server_ip"] or "",
        "domain": gateway["domain"] or "",
        "heartbeat_interval_seconds": NODE_HEARTBEAT_INTERVAL_SECONDS,
        "heartbeat_interval_sec": NODE_HEARTBEAT_INTERVAL_SECONDS,
        "config_version": config["config_version"],
        "config": config,
        "server_time": now,
    })


def handle_api_node_heartbeat(app, req, conn):
    auth = (req.authorization or "").strip()
    parts = auth.split(None, 1)
    credential = parts[1].strip() if len(parts) == 2 \
        and parts[0].lower() == "bearer" else ""
    if _node_rate_limited(app, req, conn, "node_heartbeat"):
        return api_error(req, 429, "rate_limited", app=app)
    gateway = None
    credential_kind = ""
    if credential:
        digest = node_secret_hash(credential)
        gateway = conn.execute(
            "SELECT * FROM gateways WHERE credential_hash=? "
            "AND credential_hash<>''", (digest,)).fetchone()
        if gateway is not None:
            credential_kind = "final"
        else:
            gateway = conn.execute(
                "SELECT * FROM gateways "
                "WHERE prev_credential_hash=? "
                "AND prev_credential_hash<>''",
                (digest,)).fetchone()
            if gateway is not None:
                credential_kind = "previous"
        if gateway is None:
            gateway = conn.execute(
                "SELECT * FROM gateways "
                "WHERE provisional_credential_hash=? "
                "AND provisional_credential_hash<>''",
                (digest,)).fetchone()
            if gateway is not None:
                credential_kind = "provisional"
    if gateway is None:
        app.record_attempt(conn, "node_heartbeat", req.ip, False)
        conn.commit()
        return api_error(req, 401, "invalid_gateway_credential", app=app)
    fields = parse_node_fields(req)
    if fields is None:
        return api_error(req, 400, "bad_request", app=app)
    fields["_ip"] = req.ip
    binding_error = validate_reported_binding(req, app, fields)
    if binding_error:
        return binding_error
    if fields["gateway_id"] and fields["gateway_id"] != gateway["id"]:
        return api_error(req, 403, "gateway_mismatch", app=app,
                         extra={"gateway_id": gateway["id"]})
    if fields["instance_id"] and gateway["instance_id"] \
            and fields["instance_id"] != gateway["instance_id"]:
        return api_error(req, 403, "instance_mismatch", app=app,
                         extra={"gateway_id": gateway["id"]})
    now = app.now()
    approval = gateway["approval_status"] or "awaiting_join"
    _record_gateway_report(conn, gateway, fields, now)
    if approval != "approved":
        # Pending/rejected/awaiting: heartbeat is recorded so the
        # master sees the reported instance, but no user/plan/routing
        # config is delivered and the service stays inactive.
        app.clear_attempts(conn, [("node_heartbeat", req.ip, "")])
        conn.commit()
        gateway = get_gateway(conn, gateway["id"])
        config = gateway_config(conn, gateway, now)
        status = approval if approval in ("pending_approval",
                                          "rejected") else \
            "pending_approval"
        return json_respond(req, 200, {
            "status": status,
            "code": status,
            "gateway_id": gateway["id"],
            "node_id": gateway["id"],
            "approval_status": approval,
            "enabled": False,
            "service_active": False,
            "credential_state": credential_kind,
            "public_ip": gateway["server_ip"] or "",
            "domain": gateway["domain"] or "",
            "heartbeat_interval_seconds":
                NODE_HEARTBEAT_INTERVAL_SECONDS,
            "heartbeat_interval_sec":
                NODE_HEARTBEAT_INTERVAL_SECONDS,
            "config_version": config["config_version"],
            "config": config,
            "server_time": now,
        })
    delivered_credential = None
    if credential_kind == "previous":
        # Rotation in flight: the old credential may only fetch the
        # new one; it dies when the new one is first used.
        delivered_credential = decrypt_secret(
            app, gateway["pending_credential_enc"])
        if not delivered_credential:
            conn.commit()
            return api_error(req, 500, "credential_delivery_failed",
                             app=app,
                             extra={"gateway_id": gateway["id"]})
    elif credential_kind == "provisional":
        # Approved: deliver the final credential (secure rotation).
        # The provisional stays valid only until the final credential
        # is first used, so a lost response cannot strand the node.
        delivered_credential = decrypt_secret(
            app, gateway["pending_credential_enc"])
        if not delivered_credential:
            conn.commit()
            return api_error(req, 500, "credential_delivery_failed",
                             app=app,
                             extra={"gateway_id": gateway["id"]})
    elif gateway["provisional_credential_hash"] or \
            gateway["prev_credential_hash"]:
        # Final credential confirmed: kill the provisional/previous
        # credential + the encrypted delivery copy.
        conn.execute(
            "UPDATE gateways SET provisional_credential_hash='',"
            "provisional_credential_enc='',prev_credential_hash='',"
            "pending_credential_enc='' WHERE id=?", (gateway["id"],))
        log_node_event(conn, gateway["id"], "credential_confirmed",
                       "", req.ip, now)
    for entry in fields["nodes_usage"]:
        # Usage is bookkeeping only; unknown/foreign node ids are
        # ignored, never created from a heartbeat.
        conn.execute(
            "UPDATE nodes SET "
            "last_client_count=COALESCE(?,last_client_count),"
            "usage_bytes=COALESCE(?,usage_bytes),updated_at=? "
            "WHERE gateway_id=? AND (id=? OR tenant_id=?)",
            (entry["client_count"], entry["traffic_bytes"], now,
             gateway["id"], entry["node_id"], entry["tenant_id"]))
    for entry in fields["users_usage"]:
        conn.execute(
            "UPDATE node_users SET "
            "last_client_count=COALESCE(?,last_client_count),"
            "usage_bytes=COALESCE(?,usage_bytes),updated_at=? "
            "WHERE ((?<>'' AND id=?) OR (?='' AND username=?)) "
            "AND node_id IN "
            "(SELECT id FROM nodes WHERE gateway_id=?)",
            (entry["client_count"], entry["traffic_bytes"], now,
             entry["user_id"], entry["user_id"],
             entry["user_id"], entry["username"], gateway["id"]))
        # Persist IPs registered on the node portal, capped by the
        # stored per-account max_clients, so the next snapshot does
        # not overwrite them. A heartbeat from a node that has not
        # applied the current config version is stale: its reported
        # IPs must not overwrite a fresher manual panel edit.
        reported_ips = entry.get("allowed_ips")
        applied_now = fields["applied_config_version"]
        stale = applied_now is not None and \
            applied_now < int(gateway["config_version"])
        if reported_ips is not None and entry["user_id"] and not stale:
            row = conn.execute(
                "SELECT max_clients,registered_ip FROM node_users "
                "WHERE id=? AND node_id IN "
                "(SELECT id FROM nodes WHERE gateway_id=?)",
                (entry["user_id"], gateway["id"])).fetchone()
            if row is not None:
                cap = int(row["max_clients"] or 0)
                ips = reported_ips[:cap] if cap > 1 else reported_ips[:1]
                joined = ",".join(ips)
                if joined != (row["registered_ip"] or ""):
                    conn.execute(
                        "UPDATE node_users SET registered_ip=?,"
                        "updated_at=? WHERE id=?",
                        (joined, now, entry["user_id"]))
    # Stale-panel guard: if the agent applied a config version from
    # the future (panel restored from an older backup), move the
    # panel version past it or the agent would ignore every snapshot
    # as stale forever.
    applied = fields["applied_config_version"]
    if applied is not None \
            and applied > int(gateway["config_version"]):
        conn.execute(
            "UPDATE gateways SET config_version=?,updated_at=? "
            "WHERE id=?", (applied + 1, now, gateway["id"]))
        log_node_event(conn, gateway["id"], "config_version_rebased",
                       "applied=%d" % applied, req.ip, now)
    app.clear_attempts(conn, [("node_heartbeat", req.ip, "")])
    conn.commit()
    gateway = get_gateway(conn, gateway["id"])
    config = gateway_config(conn, gateway, now)
    enabled = bool(gateway["enabled"])
    body = {
        "status": "ok" if enabled else "disabled",
        "code": "ok" if enabled else "disabled",
        "gateway_id": gateway["id"],
        "node_id": gateway["id"],
        "approval_status": "approved",
        "enabled": enabled,
        "service_active": enabled,
        "credential_state": "final",
        "public_ip": gateway["server_ip"] or "",
        "domain": gateway["domain"] or "",
        "heartbeat_interval_seconds": NODE_HEARTBEAT_INTERVAL_SECONDS,
        "heartbeat_interval_sec": NODE_HEARTBEAT_INTERVAL_SECONDS,
        "config_version": config["config_version"],
        "config": config,
        "server_time": now,
    }
    if gateway["update_version"] and gateway["update_url"] and \
            gateway["update_sha256"]:
        body["update"] = {
            "version": gateway["update_version"],
            "url": gateway["update_url"],
            "sha256": gateway["update_sha256"],
        }
    if delivered_credential:
        body["credential"] = delivered_credential
        body["credential_type"] = "bearer"
        body["status"] = "approved"
        body["code"] = "approved"
    return json_respond(req, 200, body)

# --------------------------------------------------------------------------
# brand asset
# --------------------------------------------------------------------------

FALLBACK_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">'
    '<rect width="128" height="128" rx="24" fill="#050607"/>'
    '<rect x="6" y="6" width="116" height="116" rx="20" fill="none" '
    'stroke="#22d3ee" stroke-width="4"/>'
    '<text x="64" y="82" font-family="Arial,sans-serif" font-size="58" '
    'font-weight="bold" fill="#22d3ee" text-anchor="middle">R</text>'
    '</svg>')


def handle_logo(app, req):
    """Serve panel-host/assets/rambod-panel.svg when present.

    The real logo file is produced separately; until it exists (and if
    it is ever missing on the host) a simple neon badge is served so
    the master panel never shows a broken image.
    """
    path = os.path.join(app.cfg.get("assets_dir")
                        or os.path.join(BASE_DIR, "assets"),
                        "rambod-panel.svg")
    body = None
    try:
        with open(path, "rb") as fh:
            body = fh.read()
    except OSError:
        body = None
    if not body:
        body = FALLBACK_LOGO_SVG.encode("utf-8")
    return respond(req, 200, body, "image/svg+xml; charset=utf-8",
                   extra_headers=[("Cache-Control", "public, max-age=3600")])


def handle_font(app, req):
    """Serve the self-hosted Vazirmatn variable font (Persian + Latin).

    Same file the customer panel ships; no CDN, so the master panel's
    Persian renders identically everywhere, including on cPanel hosts
    and browsers with no Persian font installed.
    """
    path = os.path.join(app.cfg.get("assets_dir")
                        or os.path.join(BASE_DIR, "assets"),
                        "vazirmatn-var.woff2")
    try:
        with open(path, "rb") as fh:
            body = fh.read()
    except OSError:
        return respond(req, 404, b"font not found", "text/plain")
    return respond(req, 200, body, "font/woff2",
                   extra_headers=[("Cache-Control",
                                   "public, max-age=86400, "
                                   "must-revalidate"),
                                  ("ETag", '"%s"' % hashlib.sha256(
                                      body).hexdigest()[:32])])


def handle_telegram_webhook(app, req, conn):
    """Telegram webhook endpoint; no cron/polling process required."""
    if req.method != "POST":
        return json_respond(req, 405, {"ok": False,
                                       "error": "POST only"})
    settings = load_bot_settings(app, conn, include_token=True)
    if not settings["enabled"] or not settings.get("token"):
        return json_respond(req, 503, {"ok": False,
                                       "error": "bot unavailable"})
    expected_hash = get_setting(conn, "bot_webhook_secret_hash", "")
    supplied = req.environ.get(
        "HTTP_X_TELEGRAM_BOT_API_SECRET_TOKEN", "")
    supplied_hash = hashlib.sha256(supplied.encode()).hexdigest() \
        if supplied else ""
    previous_hash = get_setting(
        conn, "bot_webhook_secret_hash_prev", "")
    if not supplied_hash or not (
            (expected_hash and hmac.compare_digest(
                supplied_hash, expected_hash))
            or (previous_hash and hmac.compare_digest(
                supplied_hash, previous_hash))):
        set_setting(conn, "bot_webhook_error",
                    "Unauthorized webhook attempt rejected.")
        conn.commit()
        return json_respond(req, 403, {"ok": False,
                                       "error": "unauthorized"})
    update = req.json_body
    if not isinstance(update, dict):
        return json_respond(req, 400, {"ok": False,
                                       "error": "invalid update"})
    update_id = update.get("update_id")
    if isinstance(update_id, int):
        cursor = conn.execute(
            "INSERT OR IGNORE INTO telegram_updates(scope,update_id,"
            "processed_at) VALUES('main',?,?)",
            (update_id, app.now()))
        conn.execute(
            "DELETE FROM telegram_updates WHERE processed_at<?",
            (app.now() - 30 * 86400,))
        conn.commit()
        if cursor.rowcount == 0:
            return json_respond(req, 200, {"ok": True,
                                           "duplicate": True})
    try:
        import dns_sales
        handled = dns_sales.DnsSalesBot(
            app, "main",
            transport=app.telegram_transport()).process_update(update)
    except Exception as exc:
        if isinstance(update_id, int):
            conn.execute(
                "DELETE FROM telegram_updates WHERE scope='main' "
                "AND update_id=?", (update_id,))
        error = _sanitize_bot_error(exc, settings.get("token", ""))
        set_setting(conn, "bot_webhook_error", error)
        record_bot_status(conn, "error", error, now=app.now())
        conn.commit()
        return json_respond(req, 500, {"ok": False,
                                       "error": "handler error"})
    set_setting(conn, "bot_webhook_status", "connected")
    set_setting(conn, "bot_webhook_error", "")
    set_setting(conn, "bot_webhook_checked_at", app.now())
    conn.commit()
    maybe_process_periodic(app, conn, interval=300)
    return json_respond(req, 200, {"ok": True, "handled": bool(handled)})


def handle_reseller_webhook(app, req, conn, reseller_id):
    """One reseller sales-bot webhook; secret + scoped dedupe."""
    if req.method != "POST":
        return json_respond(req, 405, {"ok": False,
                                       "error": "POST only"})
    reseller = get_reseller(conn, reseller_id)
    if reseller is None or not reseller["bot_enabled"] or \
            not reseller["enabled"] or not reseller["bot_token_enc"]:
        return json_respond(req, 503, {"ok": False,
                                       "error": "bot unavailable"})
    supplied = req.environ.get(
        "HTTP_X_TELEGRAM_BOT_API_SECRET_TOKEN", "")
    supplied_hash = hashlib.sha256(supplied.encode()).hexdigest() \
        if supplied else ""
    expected = reseller["bot_webhook_secret_hash"] or ""
    previous = reseller["bot_webhook_secret_hash_prev"] or ""
    if not supplied_hash or not (
            (expected and hmac.compare_digest(supplied_hash,
                                              expected))
            or (previous and hmac.compare_digest(supplied_hash,
                                                 previous))):
        conn.execute(
            "UPDATE resellers SET bot_webhook_error=? WHERE id=?",
            ("Unauthorized webhook attempt rejected.", reseller_id))
        conn.commit()
        return json_respond(req, 403, {"ok": False,
                                       "error": "unauthorized"})
    update = req.json_body
    if not isinstance(update, dict):
        return json_respond(req, 400, {"ok": False,
                                       "error": "invalid update"})
    update_id = update.get("update_id")
    if isinstance(update_id, int):
        cursor = conn.execute(
            "INSERT OR IGNORE INTO telegram_updates(scope,update_id,"
            "processed_at) VALUES(?,?,?)",
            (reseller_id, update_id, app.now()))
        conn.execute(
            "DELETE FROM telegram_updates WHERE processed_at<?",
            (app.now() - 30 * 86400,))
        conn.commit()
        if cursor.rowcount == 0:
            return json_respond(req, 200, {"ok": True,
                                           "duplicate": True})
    try:
        import dns_sales
        handled = dns_sales.DnsSalesBot(
            app, reseller_id,
            transport=app.telegram_transport()).process_update(
                update)
    except Exception as exc:
        if isinstance(update_id, int):
            conn.execute(
                "DELETE FROM telegram_updates WHERE scope=? AND "
                "update_id=?", (reseller_id, update_id))
        token = decrypt_secret(app, reseller["bot_token_enc"]) or ""
        conn.execute(
            "UPDATE resellers SET bot_webhook_status='error',"
            "bot_webhook_error=?,bot_webhook_checked_at=? "
            "WHERE id=?",
            (_sanitize_bot_error(exc, token), app.now(),
             reseller_id))
        conn.commit()
        return json_respond(req, 500, {"ok": False,
                                       "error": "handler error"})
    conn.execute(
        "UPDATE resellers SET bot_webhook_status='connected',"
        "bot_webhook_error='',bot_webhook_checked_at=? WHERE id=?",
        (app.now(), reseller_id))
    conn.commit()
    maybe_process_periodic(app, conn, interval=300)
    return json_respond(req, 200, {"ok": True,
                                   "handled": bool(handled)})


# --------------------------------------------------------------------------
# dispatch
# --------------------------------------------------------------------------

def wrong_host_page(app, req, conn, for_reseller):
    """Clear signpost when a panel is opened on the other panel's
    domain: no login form, no session, just the correct address."""
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    if for_reseller:
        url = reseller_login_url(app, conn)
        title = "Reseller sign-in" if en else "ورود نماینده"
        text = ("Resellers sign in on their own domain. "
                "The admin domain does not accept reseller accounts."
                if en else
                "نماینده‌ها از دامنه خودشان وارد می‌شوند؛ دامنه مدیر "
                "حساب نماینده را قبول نمی‌کند.")
        button = "Go to reseller sign-in" if en else \
            "رفتن به ورود نماینده"
    else:
        url = admin_login_url(app)
        title = "Admin sign-in" if en else "ورود مدیر"
        text = ("This is the reseller domain. The admin panel "
                "lives on its own domain." if en else
                "این دامنه نماینده‌هاست؛ پنل مدیر روی دامنه خودش است.")
        button = "Go to admin sign-in" if en else "رفتن به ورود مدیر"
    body = ('<div class="card"><h1>%s</h1>'
            '<p class="muted">%s</p>'
            '<p class="mono" dir="ltr" '
            'style="word-break:break-all">%s</p>'
            '<div class="form-foot"><a class="btn block" href="%s">'
            '%s</a></div></div>'
            % (esc(title), esc(text), esc(url), esc(url), esc(button)))
    return respond(req, 403, page(req, title, body))


def _miniapp_route(app, req, conn):
    """Telegram Mini App page + API, or None when not a miniapp path.

    Scope comes from the path (page) or ?scope=/body (API) and is
    always re-validated against that bot's token server-side.
    """
    path = req.path
    if path != "/miniapp" and not path.startswith("/miniapp/"):
        return None
    import miniapp as miniapp_mod
    if path.startswith("/miniapp/api/"):
        action = path[len("/miniapp/api/"):]
        scope = req.query.get("scope") or ""
        if not scope and isinstance(req.json_body, dict):
            scope = str(req.json_body.get("scope") or "")
        return miniapp_mod.handle_miniapp(
            app, req, conn, scope or "main", action=action)
    scope = path[len("/miniapp"):].strip("/") or "main"
    return miniapp_mod.handle_miniapp(app, req, conn, scope)


def handle_landing(app, req, conn):
    """Public Matrix landing on / for anonymous visitors.

    No panel link, no operational data; master slogan/logo only.
    Signed-in admins are redirected to the dashboard by dispatch.
    """
    branding = master_branding(conn)
    slogan = branding["slogan"] or "quiet node"
    logo = ('<img src="%s" alt="RMD PANEL" '
            'style="width:auto;max-width:min(320px,84vw);'
            'height:92px;object-fit:contain;margin-bottom:1rem">'
            % esc(branding["logo"] or DEFAULT_LOGO_URL))
    body = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="dark">
<meta name="robots" content="noindex, nofollow">
<title>RMD PANEL</title>
<link rel="icon" href="__FAVICON__">
<style>
:root { color-scheme: dark; }
* { box-sizing: border-box; }
html, body { height: 100%; }
body { margin: 0; background: #000; color: #00ff41;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  display: flex; align-items: center; justify-content: center;
  min-height: 100vh; min-height: 100dvh; overflow: hidden; }
#matrix { position: fixed; inset: 0; width: 100%; height: 100%;
  display: block; }
.brand { position: relative; text-align: center; padding: 0 1.5rem; }
.brand h1 { margin: 0; font-size: clamp(2rem, 8vw, 4rem);
  font-weight: 700; letter-spacing: .35em; text-indent: .35em;
  text-shadow: 0 0 18px rgba(0, 255, 65, .55); }
.brand p.sub { margin: 1rem 0 0; font-size: 1rem;
  letter-spacing: .15em; color: #00b324; }
.brand p.static-fallback { display: none; margin: 1.5rem auto 0;
  max-width: 34rem; font-size: .85rem; line-height: 1.7;
  letter-spacing: .2em; color: #00b324; word-break: break-all; }
@media (prefers-reduced-motion: reduce) {
  #matrix { display: none; }
  .brand p.static-fallback { display: block; } }
</style>
</head>
<body data-landing="matrix">
<canvas id="matrix" aria-hidden="true"></canvas>
<main class="brand">
__LOGO__
<h1>RMD PANEL</h1>
<p class="sub">__SLOGAN__</p>
<p class="static-fallback" aria-hidden="true">01001000 01111001 01110000 01100101 01110010 01000100 01001110 01010011</p>
</main>
<noscript><p style="position:relative;text-align:center;color:#00ff41">RMD PANEL</p></noscript>
<script>
(function () {
  try {
    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  } catch (e) { return; }
  var canvas = document.getElementById('matrix');
  if (!canvas || !canvas.getContext) return;
  var ctx = canvas.getContext('2d');
  if (!ctx) return;
  var glyphs = '01';
  var fontSize = 16;
  var drops = [];
  var width = 0, height = 0;
  function resize() {
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var cols = Math.max(1, Math.floor(width / fontSize));
    drops = [];
    for (var i = 0; i < cols; i++) drops[i] = Math.floor(Math.random() * -40);
    ctx.fillStyle = '#000';
    ctx.fillRect(0, 0, width, height);
  }
  resize();
  window.addEventListener('resize', resize);
  var last = 0;
  var hidden = false;
  document.addEventListener('visibilitychange', function () { hidden = document.hidden; });
  function frame(now) {
    requestAnimationFrame(frame);
    if (hidden) return;
    if (now - last < 80) return;
    last = now;
    ctx.fillStyle = 'rgba(0, 0, 0, 0.08)';
    ctx.fillRect(0, 0, width, height);
    ctx.font = fontSize + 'px monospace';
    for (var i = 0; i < drops.length; i++) {
      var ch = glyphs.charAt(Math.floor(Math.random() * glyphs.length));
      ctx.fillStyle = Math.random() < 0.025 ? '#ccffd9' : '#00ff41';
      ctx.fillText(ch, i * fontSize, drops[i] * fontSize);
      if (drops[i] * fontSize > height && Math.random() > 0.976) drops[i] = 0;
      drops[i]++;
    }
  }
  requestAnimationFrame(frame);
})();
</script>
</body>
</html>
"""
    body = body.replace("__LOGO__", logo).replace(
        "__SLOGAN__", esc(slogan)).replace(
        "__FAVICON__", esc(branding["logo"] or DEFAULT_LOGO_URL))
    return respond(req, 200, body.encode("utf-8"))


def handle_api_sub(app, req, conn, token, host_reseller=None):
    """GET /api/sub/<token>: subscription JSON, no secrets."""
    if not sub_portal_settings(conn)["enabled"]:
        return json_respond(req, 404, {"status": "not_found"})
    if app.recent_failures(conn, "sub_view", req.ip, API_WINDOW) \
            >= API_MAX_FAILURES:
        return json_respond(req, 429, {"status": "rate_limited"})
    user = conn.execute(
        "SELECT * FROM node_users WHERE sub_token_hash=? "
        "AND sub_token_hash<>''",
        (node_secret_hash(token),)).fetchone()
    if user is None:
        app.record_attempt(conn, "sub_view", req.ip, False)
        conn.commit()
        return json_respond(req, 404, {"status": "not_found"})
    reseller = get_reseller(conn, user["reseller_id"]) \
        if user["reseller_id"] else None
    if host_reseller is not None and (
            reseller is None or reseller["id"] != host_reseller["id"]):
        return json_respond(req, 404, {"status": "not_found"})
    now = app.now()
    status = user_status_key(user, now)
    if reseller is not None and status == "active":
        _wallet, _active = reseller_wallet_state(conn, reseller, now)
        if not _active:
            status = "disabled"
    node = get_logical_node(conn, user["node_id"])
    gateway = get_gateway(conn, node["gateway_id"]) if node else None
    primary, secondary = gateway_dns_pair(gateway)
    cap = int(user["traffic_cap_bytes"] or 0)
    used = int(user["usage_bytes"] or 0)
    portal = sub_portal_settings(conn)
    return json_respond(req, 200, {
        "status": status,
        "enabled": status == "active",
        "username": user["username"],
        "customer": user["customer"],
        "plan": normalize_plan(user["plan"]) or "gaming",
        "portal_title": portal["title"] or (
            reseller["brand_name"] if reseller else "") or "RMD PANEL",
        "usage_bytes": used,
        "traffic_cap_bytes": cap,
        "remaining_bytes": max(0, cap - used) if cap else None,
        "expires_at": int(user["expires_at"])
        if user["expires_at"] else None,
        "days_left": max(0, (int(user["expires_at"]) - now + 86399)
                         // 86400) if user["expires_at"] else None,
        "traffic_reset_cycle": user["traffic_reset_cycle"]
        if "traffic_reset_cycle" in user.keys() else "",
        "dns": {"primary": primary, "secondary": secondary},
        "dns_servers": [v for v in (primary, secondary) if v],
        "registered_ips": parse_registered_ips(user["registered_ip"]),
        "current_ip": req.ip,
        "max_clients": int(user["max_clients"] or 0),
        "server_time": now,
    })


def _rest_client_json(conn, user, now):
    node = get_logical_node(conn, user["node_id"])
    return {
        "id": user["id"],
        "username": user["username"],
        "customer": user["customer"],
        "plan": normalize_plan(user["plan"]) or "gaming",
        "status": user_status_key(user, now),
        "enabled": bool(user["enabled"]),
        "node_id": user["node_id"],
        "tenant_id": node["tenant_id"] if node else "",
        "gateway_id": node["gateway_id"] if node else "",
        "reseller_id": user["reseller_id"] or None,
        "registered_ips": parse_registered_ips(user["registered_ip"]),
        "traffic_cap_bytes": int(user["traffic_cap_bytes"] or 0),
        "usage_bytes": int(user["usage_bytes"] or 0),
        "max_clients": int(user["max_clients"] or 0),
        "expires_at": int(user["expires_at"])
        if user["expires_at"] else None,
        "note": user["note"] if "note" in user.keys() else "",
        "traffic_reset_cycle": user["traffic_reset_cycle"]
        if "traffic_reset_cycle" in user.keys() else "",
        "download_enabled": user_download_enabled(user),
        # [] = inherit global categories (or explicit none when
        # custom_policies_explicit is true).
        "custom_policies": user_custom_policies(user) or [],
        "custom_policies_explicit":
            user_custom_policies(user) is not None,
        "usage_reset_at": int(user["usage_reset_at"] or 0)
        if "usage_reset_at" in user.keys() else 0,
        "created_at": int(user["created_at"]),
        "updated_at": int(user["updated_at"]),
    }



def _rest_error(req, status, code, message):
    return json_respond(req, status, {
        "status": code, "error": message})


def _rest_body(req):
    if isinstance(req.json_body, dict):
        return req.json_body
    return dict(req.form)


def _rest_parse_ips(value, max_clients=0):
    """Strict multi-IP parse for the REST API: (ips, error)."""
    if value is None or value == "":
        return [], ""
    if isinstance(value, list):
        parts = [str(v).strip() for v in value]
    else:
        parts = [v.strip() for v in re.split(r"[,;\s]+", str(value))
                 if v.strip()]
    ips = []
    for part in parts:
        try:
            if "/" in part:
                network = ipaddress.ip_network(part, strict=False)
                if network.num_addresses != 1:
                    return None, "registered_ips must be host IPs"
                item = network.network_address.compressed
            else:
                item = ipaddress.ip_address(part).compressed
        except Exception:
            return None, "registered_ips contains an invalid IP"
        if item not in ips:
            ips.append(item)
    if len(ips) > 16:
        return None, "registered_ips limit is 16"
    if max_clients and len(ips) > max_clients:
        return None, "registered_ips exceed max_clients"
    return ips, ""


def _rest_bool(value, default=None):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "on", "yes"):
        return True
    if text in ("0", "false", "off", "no"):
        return False
    return default


REST_ENDPOINTS = (
    ("GET", "status", "Panel, gateway, node and client counts"),
    ("GET", "version", "Panel and API version"),
    ("GET", "docs", "This documentation (HTML)"),
    ("GET", "openapi.json", "OpenAPI description (JSON)"),
    ("GET", "stats", "Aggregated gateway/node/client statistics"),
    ("GET", "clients", "List clients"),
    ("POST", "clients", "Create a client (username required; "
     "node_id/tenant_id/gateway_id, customer, traffic_cap_gb/bytes, "
     "max_clients, expires_at/expires_days, registered_ips, "
     "custom_policies, download_enabled, note, "
     "traffic_reset_cycle)"),
    ("GET", "clients/{id}", "One client"),
    ("PUT", "clients/{id}", "Update a client (any create field, "
     "plus enabled and days_to_add; custom_policies [] inherits "
     "globals, null clears an explicit selection)"),
    ("DELETE", "clients/{id}", "Delete a client"),
    ("POST", "clients/{id}/regenerate-token",
     "Replace the subscription token; the old link stops working"),
    ("POST", "clients/{id}/reset-traffic",
     "Zero the client's usage (synced to the node)"),
    ("GET", "policies", "Gaming category catalog and access policy"),
    ("POST", "policies", "Toggle one gaming category globally: "
     "{key, enabled}; syncs to every node"),
    ("POST", "cache/flush",
     "Command every gateway to flush its DNS cache on next "
     "heartbeat (optional {gateway_id} for one gateway)"),
)


def _rest_openapi(version):
    paths = {}
    for method, rest, summary in REST_ENDPOINTS:
        path = "/api/%s/%s" % (version, rest)
        paths.setdefault(path, {})[method.lower()] = {
            "summary": summary,
            "responses": {"200": {"description": "OK"},
                          "401": {"description":
                                  "Missing or invalid API key"}}}
    return {
        "openapi": "3.0.3",
        "info": {"title": "RMD PANEL REST API", "version": version},
        "servers": [{"url": "/"}],
        "components": {"securitySchemes": {"bearerAuth": {
            "type": "http", "scheme": "bearer"}}},
        "security": [{"bearerAuth": []}],
        "paths": paths,
    }


def _rest_docs_html(req, version):
    rows = "".join(
        '<tr><td class="mono">%s</td><td class="mono" dir="ltr">'
        '/api/%s/%s</td><td>%s</td></tr>'
        % (method, version, esc(rest), esc(summary))
        for method, rest, summary in REST_ENDPOINTS)
    body = ('<div class="card"><h1>RMD PANEL REST API %s</h1>'
            '<p class="muted">Bearer API key on the admin domain. '
            'Machine-readable spec: <span class="mono" dir="ltr">'
            'GET /api/%s/openapi.json</span></p>'
            '<div class="table-wrap"><table class="responsive">'
            '<tbody>%s</tbody></table></div></div>'
            % (version, version, rows))
    return respond(req, 200, page(req, "REST API docs", body))


def _rest_stats(conn, now, version):
    gateways = conn.execute("SELECT * FROM gateways").fetchall()
    users = conn.execute("SELECT * FROM node_users").fetchall()
    totals = {}
    per_gateway = []
    for gateway in gateways:
        stats = gateway_stats(gateway)
        for key, value in stats.items():
            if isinstance(value, (int, float)) \
                    and not isinstance(value, bool):
                totals[key] = totals.get(key, 0) + value
        per_gateway.append({
            "id": gateway["id"], "name": gateway["name"],
            "status": gateway_status_key(gateway, now),
            "config_version": int(gateway["config_version"]),
            "cache_flush_seq": int(gateway["cache_flush_seq"] or 0)
            if "cache_flush_seq" in gateway.keys() else 0,
            "last_heartbeat_at": gateway["last_heartbeat_at"],
            "stats": stats,
        })
    by_status = {}
    for user in users:
        key = user_status_key(user, now)
        by_status[key] = by_status.get(key, 0) + 1
    hits = int(totals.get("cache_hits") or 0)
    misses = int(totals.get("cache_misses") or 0)
    return {
        "status": "ok", "panel": "RMD PANEL",
        "version": PANEL_VERSION, "api_version": version,
        "server_time": now,
        "gateways": len(gateways),
        "gateways_online": sum(
            1 for g in gateways
            if gateway_status_key(g, now) == "online"),
        "nodes": conn.execute(
            "SELECT COUNT(*) AS c FROM nodes").fetchone()["c"],
        "clients": len(users),
        "clients_by_status": by_status,
        "resellers": conn.execute(
            "SELECT COUNT(*) AS c FROM resellers").fetchone()["c"],
        "usage_bytes_total": sum(
            int(u["usage_bytes"] or 0) for u in users),
        "traffic_cap_bytes_total": sum(
            int(u["traffic_cap_bytes"] or 0) for u in users),
        "cache": {"hits": hits, "misses": misses,
                  "items": int(totals.get("cache_items") or 0),
                  "hit_ratio": (hits / float(hits + misses))
                  if hits + misses else None},
        "node_stats_totals": totals,
        "per_gateway": per_gateway,
    }


def regenerate_user_sub_token(app, conn, user):
    """Replace the subscription token; the old link stops working."""
    raw = "rmd_sub_" + secrets.token_urlsafe(24)
    conn.execute(
        "UPDATE node_users SET sub_token_hash=?,sub_token_enc=?,"
        "updated_at=? WHERE id=?",
        (node_secret_hash(raw), encrypt_secret(app, raw),
         app.now(), user["id"]))
    conn.commit()
    return raw


def handle_rest_api(app, req, conn, version, rest):
    """Bearer-key REST API on the admin domain (/api/v1|v2/*)."""
    if app.recent_failures(conn, "rest_api", req.ip, API_WINDOW) \
            >= API_MAX_FAILURES:
        return json_respond(req, 429, {"status": "rate_limited"})
    auth = (req.authorization or "").strip()
    parts = auth.split(None, 1)
    supplied = parts[1].strip() if len(parts) == 2 \
        and parts[0].lower() == "bearer" else ""
    if not api_key_ok(conn, supplied):
        app.record_attempt(conn, "rest_api", req.ip, False)
        conn.commit()
        return json_respond(req, 401, {
            "status": "unauthorized",
            "error": "Missing or invalid API key"})
    now = app.now()
    method = req.method
    if rest == "docs" and method == "GET":
        return _rest_docs_html(req, version)
    if rest == "openapi.json" and method == "GET":
        return json_respond(req, 200, _rest_openapi(version))
    if rest == "stats" and method == "GET":
        return json_respond(req, 200, _rest_stats(conn, now, version))
    if rest == "cache/flush" and method == "POST":
        data = _rest_body(req)
        gateway_id = str(data.get("gateway_id") or "").strip()
        if gateway_id:
            gateway = get_gateway(conn, gateway_id)
            if gateway is None:
                return _rest_error(req, 404, "not_found",
                                   "gateway not found")
            targets = [gateway]
        else:
            targets = conn.execute(
                "SELECT * FROM gateways").fetchall()
        flushed = []
        for gateway in targets:
            conn.execute(
                "UPDATE gateways SET cache_flush_seq="
                "cache_flush_seq+1 WHERE id=?", (gateway["id"],))
            bump_gateway_config(conn, gateway["id"], now)
            log_node_event(conn, gateway["id"],
                           "cache_clear_requested",
                           "api flush; applies on next heartbeat",
                           req.ip, now)
            row = get_gateway(conn, gateway["id"])
            flushed.append({
                "gateway_id": gateway["id"],
                "cache_flush_seq": int(row["cache_flush_seq"] or 0),
                "config_version": int(row["config_version"])})
        conn.commit()
        return json_respond(req, 200, {
            "flushed": True, "gateways": flushed,
            "applies": "next heartbeat"})
    if rest == "status" and method == "GET":
        gateways = conn.execute("SELECT * FROM gateways").fetchall()
        users = conn.execute("SELECT * FROM node_users").fetchall()
        return json_respond(req, 200, {
            "status": "ok", "panel": "RMD PANEL",
            "version": PANEL_VERSION, "api_version": version,
            "server_time": now,
            "gateways": len(gateways),
            "gateways_online": sum(
                1 for g in gateways
                if gateway_status_key(g, now) == "online"),
            "nodes": conn.execute(
                "SELECT COUNT(*) AS c FROM nodes").fetchone()["c"],
            "clients": len(users),
            "clients_active": sum(
                1 for u in users
                if user_status_key(u, now) == "active"),
            "resellers": conn.execute(
                "SELECT COUNT(*) AS c FROM resellers").fetchone()["c"],
        })
    if rest == "version" and method == "GET":
        return json_respond(req, 200, {
            "panel": "RMD PANEL", "version": PANEL_VERSION,
            "api_version": version})
    if rest == "policies" and method == "GET":
        policy = access_policy(conn)
        definitions = get_plan_definitions(conn)
        active = set(definitions.get("gaming", []))
        return json_respond(req, 200, {
            "plan_definitions": definitions,
            "catalog": [{
                "key": key, "label_en": label_en,
                "label_fa": label_fa,
                "enabled": key in active, "locked": False,
            } for key, label_en, label_fa in PLAN_POLICY_CATALOG],
            "policies": [{
                "key": key, "enabled": key in active,
            } for key in PLAN_POLICY_KEYS],
            "custom_blocked": policy["custom_blocked"],
            "custom_direct": policy["custom_direct"],
            "allow_all": policy["allow_all"],
            "rate_limit_qps": policy["rate_limit_qps"],
            "upstreams": policy["upstreams"],
        })
    if rest == "policies" and method == "POST":
        data = _rest_body(req)
        key = str(data.get("key") or "").strip()
        if key not in PLAN_POLICY_KEYS:
            return _rest_error(
                req, 400, "bad_request",
                "key must be one of the gaming catalog keys")
        enabled = _rest_bool(data.get("enabled"))
        if enabled is None:
            return _rest_error(req, 400, "bad_request",
                               "enabled must be a boolean")
        definitions = get_plan_definitions(conn)
        keys = set(definitions.get("gaming", []))
        if enabled:
            keys.add(key)
        else:
            keys.discard(key)
        definitions["gaming"] = [
            k for k in PLAN_POLICY_KEYS if k in keys]
        set_setting(conn, "plan_rules_json",
                    json.dumps(definitions))
        for gateway in conn.execute(
                "SELECT id FROM gateways").fetchall():
            bump_gateway_config(conn, gateway["id"], now)
            log_node_event(
                conn, gateway["id"], "policy_toggled",
                "api %s=%s" % (key, "on" if enabled else "off"),
                req.ip, now)
        conn.commit()
        return json_respond(req, 200, {
            "key": key, "enabled": enabled,
            "plan_definitions": definitions})
    if rest == "clients" and method == "GET":
        users = conn.execute(
            "SELECT * FROM node_users ORDER BY created_at").fetchall()
        return json_respond(req, 200, {
            "clients": [_rest_client_json(conn, u, now)
                        for u in users]})
    if rest == "clients" and method == "POST":
        data = req.json_body if isinstance(req.json_body, dict) \
            else dict(req.form)
        username = str(data.get("username") or "").strip()
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$",
                        username):
            return json_respond(req, 400, {
                "status": "bad_request",
                "error": "username is required (letters/digits/._-)"})
        node = None
        node_ref = str(data.get("node_id")
                       or data.get("tenant_id") or "").strip()
        gateway_ref = str(data.get("gateway_id") or "").strip()
        if node_ref:
            node = get_logical_node(conn, node_ref) or conn.execute(
                "SELECT * FROM nodes WHERE tenant_id=?",
                (node_ref,)).fetchone()
            if node is None:
                return json_respond(req, 404, {
                    "status": "not_found", "error": "node not found"})
        elif gateway_ref:
            gateway = get_gateway(conn, gateway_ref)
            if gateway is None:
                return json_respond(req, 404, {
                    "status": "not_found",
                    "error": "gateway not found"})
            nodes = logical_nodes_of(conn, gateway["id"])
            node = nodes[0] if nodes else None
            if node is None:
                return json_respond(req, 400, {
                    "status": "bad_request",
                    "error": "gateway has no logical node"})
        else:
            default_id = get_setting(
                conn, "dns_sales_default_node_id", "")
            if default_id:
                node = get_logical_node(conn, default_id)
            if node is None:
                node = conn.execute(
                    "SELECT n.* FROM nodes n JOIN gateways g "
                    "ON g.id=n.gateway_id "
                    "WHERE g.owner_reseller_id='' "
                    "ORDER BY g.rowid,n.rowid LIMIT 1").fetchone()
            if node is None:
                return json_respond(req, 400, {
                    "status": "bad_request",
                    "error": "no master node exists yet"})
        gateway = get_gateway(conn, node["gateway_id"])
        if gateway is not None and gateway["owner_reseller_id"]:
            return json_respond(req, 403, {
                "status": "forbidden",
                "error": "reseller-owned node; use the reseller panel"})
        customer = str(data.get("customer") or "").strip()[:80]
        note = str(data.get("note") or "").strip()
        if len(note) > 500:
            return json_respond(req, 400, {
                "status": "bad_request", "error": "note too long"})
        cycle = str(data.get("traffic_reset_cycle")
                    or "").strip().lower()
        if cycle not in ("", "daily", "weekly", "monthly"):
            return json_respond(req, 400, {
                "status": "bad_request",
                "error": "traffic_reset_cycle must be daily, weekly "
                         "or monthly"})
        try:
            if data.get("traffic_cap_bytes") is not None:
                cap_bytes = int(data["traffic_cap_bytes"])
            elif data.get("traffic_cap_gb") is not None:
                cap_bytes = int(float(data["traffic_cap_gb"])
                                * 1024 ** 3)
            else:
                cap_bytes = 0
            max_clients = int(data["max_clients"]) \
                if data.get("max_clients") is not None else 1
            expires_at = None
            if data.get("expires_at"):
                expires_at = int(data["expires_at"])
            elif data.get("expires_days"):
                expires_at = now + int(data["expires_days"]) * 86400
        except (TypeError, ValueError):
            return json_respond(req, 400, {
                "status": "bad_request",
                "error": "numeric fields must be numbers"})
        if cap_bytes < 0 or not 0 <= max_clients <= 1000000:
            return json_respond(req, 400, {
                "status": "bad_request",
                "error": "cap/max_clients out of range"})
        ips, ip_error = _rest_parse_ips(
            data.get("registered_ips")
            if data.get("registered_ips") is not None
            else data.get("registered_ip"), max_clients)
        if ip_error:
            return _rest_error(req, 400, "bad_request", ip_error)
        try:
            # [] inherits globals (server contract); [] with
            # custom_policies_explicit=true means no category.
            if data.get("custom_policies") == [] and not \
                    _rest_bool(
                        data.get("custom_policies_explicit"), False):
                custom_policies = ""
            else:
                custom_policies = normalize_custom_policies_input(
                    data.get("custom_policies")
                    if "custom_policies" in data else None)
        except ValueError as exc:
            return _rest_error(req, 400, "bad_request", str(exc))
        download_enabled = _rest_bool(
            data.get("download_enabled"), True)
        enabled_flag = _rest_bool(data.get("enabled"), True)
        new_id = str(uuid.uuid4())
        try:
            conn.execute(
                "INSERT INTO node_users(id,node_id,customer,username,"
                "plan,registered_ip,traffic_cap_bytes,max_clients,"
                "expires_at,enabled,download_enabled,"
                "custom_policies,note,traffic_reset_cycle,"
                "created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (new_id, node["id"], customer, username, "gaming",
                 ",".join(ips), cap_bytes, max_clients, expires_at,
                 1 if enabled_flag else 0,
                 1 if download_enabled else 0, custom_policies,
                 note, cycle, now, now))
        except sqlite3.IntegrityError:
            conn.rollback()
            return json_respond(req, 409, {
                "status": "conflict",
                "error": "username already exists on this node"})
        bump_gateway_config(conn, node["gateway_id"], now)
        log_node_event(conn, node["gateway_id"], "user_assigned",
                       "api username=%s" % username, req.ip, now,
                       node_id=node["id"])
        conn.commit()
        user = get_node_user(conn, new_id)
        return json_respond(req, 201, {
            "client": _rest_client_json(conn, user, now)})
    action_match = re.match(
        r"^clients/([A-Za-z0-9-]+)/"
        r"(regenerate-token|regenerate-uuid|reset-traffic)$", rest)
    if action_match:
        if method != "POST":
            return _rest_error(req, 405, "method_not_allowed",
                               "POST only")
        user = get_node_user(conn, action_match.group(1))
        if user is None:
            return _rest_error(req, 404, "not_found",
                               "client not found")
        node = get_logical_node(conn, user["node_id"])
        gateway_id = node["gateway_id"] if node else ""
        if action_match.group(2) == "reset-traffic":
            conn.execute(
                "UPDATE node_users SET usage_bytes=0,"
                "usage_reset_at=?,updated_at=? WHERE id=?",
                (now, now, user["id"]))
            if gateway_id:
                bump_gateway_config(conn, gateway_id, now)
                log_node_event(
                    conn, gateway_id, "user_usage_reset",
                    "api username=%s" % user["username"], req.ip,
                    now, node_id=user["node_id"])
            conn.commit()
            return json_respond(req, 200, {
                "reset": True,
                "client": _rest_client_json(
                    conn, get_node_user(conn, user["id"]), now)})
        try:
            token = regenerate_user_sub_token(app, conn, user)
        except Exception:
            conn.rollback()
            return _rest_error(
                req, 503, "unavailable",
                "secure secret storage is unavailable")
        if gateway_id:
            log_node_event(
                conn, gateway_id, "sub_token_regenerated",
                "api username=%s" % user["username"], req.ip, now,
                node_id=user["node_id"])
            conn.commit()
        return json_respond(req, 200, {
            "token": token, "uuid": token,
            "subscription_url": subscription_url(
                app, conn, user, token),
            "client": _rest_client_json(
                conn, get_node_user(conn, user["id"]), now)})
    match = re.match(r"^clients/([A-Za-z0-9-]+)$", rest)
    if match and method in ("GET", "PUT", "PATCH", "DELETE"):
        user = get_node_user(conn, match.group(1))
        if user is None:
            return json_respond(req, 404, {
                "status": "not_found", "error": "client not found"})
        if method == "GET":
            return json_respond(req, 200, {
                "client": _rest_client_json(conn, user, now)})
        node = get_logical_node(conn, user["node_id"])
        gateway_id = node["gateway_id"] if node else ""
        if method == "DELETE":
            end_reseller_user_billing(conn, user["id"], now)
            conn.execute("DELETE FROM node_users WHERE id=?",
                         (user["id"],))
            if gateway_id:
                bump_gateway_config(conn, gateway_id, now)
                log_node_event(conn, gateway_id, "user_deleted",
                               "api username=%s" % user["username"],
                               req.ip, now, node_id=user["node_id"])
            conn.commit()
            return json_respond(req, 200, {
                "deleted": True, "id": user["id"]})
        # PUT/PATCH: partial update, only sent fields change.
        data = _rest_body(req)
        updates = {}
        if "username" in data:
            username = str(data.get("username") or "").strip()
            if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$",
                            username):
                return _rest_error(req, 400, "bad_request",
                                   "username is not valid")
            updates["username"] = username
        if "customer" in data:
            updates["customer"] = str(
                data.get("customer") or "").strip()[:80]
        if "note" in data:
            note = str(data.get("note") or "").strip()
            if len(note) > 500:
                return _rest_error(req, 400, "bad_request",
                                   "note too long")
            updates["note"] = note
        if "traffic_reset_cycle" in data:
            cycle = str(data.get("traffic_reset_cycle")
                        or "").strip().lower()
            if cycle not in ("", "daily", "weekly", "monthly"):
                return _rest_error(
                    req, 400, "bad_request",
                    "traffic_reset_cycle must be daily, weekly "
                    "or monthly")
            updates["traffic_reset_cycle"] = cycle
        try:
            if data.get("traffic_cap_bytes") is not None:
                updates["traffic_cap_bytes"] = int(
                    data["traffic_cap_bytes"])
            elif data.get("traffic_cap_gb") is not None:
                updates["traffic_cap_bytes"] = int(
                    float(data["traffic_cap_gb"]) * 1024 ** 3)
            if data.get("max_clients") is not None:
                updates["max_clients"] = int(data["max_clients"])
            if "expires_at" in data:
                updates["expires_at"] = int(data["expires_at"]) \
                    if data.get("expires_at") else None
            elif data.get("expires_days") is not None:
                updates["expires_at"] = now + int(
                    data["expires_days"]) * 86400
            if data.get("days_to_add") is not None:
                base = max(now, int(user["expires_at"] or now))
                updates["expires_at"] = base + int(
                    data["days_to_add"]) * 86400
        except (TypeError, ValueError):
            return _rest_error(req, 400, "bad_request",
                               "numeric fields must be numbers")
        if updates.get("traffic_cap_bytes", 0) < 0 or not \
                0 <= updates.get("max_clients",
                                 int(user["max_clients"] or 0)) \
                <= 1000000:
            return _rest_error(req, 400, "bad_request",
                               "cap/max_clients out of range")
        if "enabled" in data:
            enabled_flag = _rest_bool(data.get("enabled"))
            if enabled_flag is None:
                return _rest_error(req, 400, "bad_request",
                                   "enabled must be a boolean")
            updates["enabled"] = 1 if enabled_flag else 0
        if "download_enabled" in data:
            download_flag = _rest_bool(data.get("download_enabled"))
            if download_flag is None:
                return _rest_error(
                    req, 400, "bad_request",
                    "download_enabled must be a boolean")
            updates["download_enabled"] = 1 if download_flag else 0
        if "custom_policies" in data:
            # null clears back to inherit; [] is explicit none...
            # except the server contract where [] inherits: keep
            # host semantics explicit via the _explicit flag, so
            # [] sent alone inherits and []+explicit means none.
            if data.get("custom_policies") is None:
                updates["custom_policies"] = ""
            elif data.get("custom_policies") == [] and not \
                    _rest_bool(
                        data.get("custom_policies_explicit"), False):
                updates["custom_policies"] = ""
            else:
                try:
                    updates["custom_policies"] = \
                        normalize_custom_policies_input(
                            data.get("custom_policies"))
                except ValueError as exc:
                    return _rest_error(req, 400, "bad_request",
                                       str(exc))
        if "registered_ips" in data or "registered_ip" in data:
            ips, ip_error = _rest_parse_ips(
                data.get("registered_ips")
                if "registered_ips" in data
                else data.get("registered_ip"),
                updates.get("max_clients",
                            int(user["max_clients"] or 0)))
            if ip_error:
                return _rest_error(req, 400, "bad_request", ip_error)
            updates["registered_ip"] = ",".join(ips)
        if not updates:
            return _rest_error(req, 400, "bad_request",
                               "no updatable field sent")
        settle_reseller_billing(conn, user["reseller_id"], now)
        assignments = ",".join("%s=?" % key for key in updates)
        try:
            conn.execute(
                "UPDATE node_users SET %s,updated_at=? WHERE id=?"
                % assignments,
                tuple(updates.values()) + (now, user["id"]))
        except sqlite3.IntegrityError:
            conn.rollback()
            return _rest_error(
                req, 409, "conflict",
                "username already exists on this node")
        if gateway_id:
            bump_gateway_config(conn, gateway_id, now)
            log_node_event(conn, gateway_id, "user_edited",
                           "api username=%s" % updates.get(
                               "username", user["username"]),
                           req.ip, now, node_id=user["node_id"])
        conn.commit()
        return json_respond(req, 200, {
            "client": _rest_client_json(
                conn, get_node_user(conn, user["id"]), now)})
    if rest in ("status", "version", "policies", "clients",
                "docs", "openapi.json", "stats", "cache/flush") \
            or match or action_match:
        return json_respond(req, 405, {
            "status": "method_not_allowed"})
    return json_respond(req, 404, {"status": "not_found"})


def dispatch(app, req):
    conn = app.db()
    try:
        req.neon = get_neon_color(conn)
        req.master_logo = master_branding(conn)["logo"]
        req.lang = master_lang(conn, req.cookies.get("wpd_lang", ""))
        path, method = req.path, req.method
        # Host split (allowlist — an unknown Host gets nothing):
        #   connect host  -> node join/heartbeat API only
        #   reseller host -> reseller sign-in/panel only
        #   admin host    -> admin panel, webhooks, subscriptions
        #   a reseller's verified subscription domain -> that
        #   reseller's subscription pages only
        # Session/CSRF cookies are host-only (no Domain attribute),
        # so admin and reseller sessions never cross subdomains.
        res_domain = reseller_domain(app, conn)
        is_admin_host = req.host in admin_domains(app) or \
            req.host in ("localhost", "127.0.0.1", "::1")
        if req.host == connect_domain(app):
            if path not in CUSTOMER_API_PATHS:
                return json_respond(req, 404, {"status": "not_found"})
        elif path in CUSTOMER_API_PATHS and not (
                is_admin_host or req.host == res_domain):
            # Node join/heartbeat are authenticated by the one-time
            # join code / node credential, so they also work on the
            # panel address the installer asks for. Unknown hosts and
            # custom subscription domains still get nothing.
            return json_respond(req, 404, {"status": "not_found"})
        if req.host == res_domain:
            req.master_logo = ""
            if path == "/" and method == "GET":
                return redirect(
                    req, "/reseller"
                    if current_reseller(app, req, conn) is not None
                    else "/reseller/login")
            if path in ("/login", "/setup", "/logout") or \
                    path == "/admin" or path.startswith("/admin/"):
                return wrong_host_page(app, req, conn,
                                       for_reseller=False)
            if not (path == "/reseller"
                    or path in CUSTOMER_API_PATHS
                    or path == "/status"
                    or path.startswith("/reseller/")
                    or path.startswith("/assets/")
                    or path.startswith("/pay/callback/")
                    or path == "/miniapp"
                    or path.startswith("/miniapp/")
                    or re.match(r"^/lang/(en|fa)$", path)):
                return json_respond(req, 404,
                                    {"status": "not_found"})
        elif is_admin_host:
            if path == "/reseller" or path.startswith("/reseller/"):
                return wrong_host_page(app, req, conn,
                                       for_reseller=True)
        # Reseller custom subscription domain: only that reseller's
        # subscription pages exist there; admin/reseller login and
        # every other route stay closed (neutral 404).
        host_reseller = None
        if not is_admin_host and req.host not in (
                connect_domain(app), res_domain):
            claimed = conn.execute(
                "SELECT * FROM resellers WHERE sub_domain=?",
                (req.host,)).fetchone()
            if claimed is None or \
                    claimed["sub_domain_status"] != "verified":
                # Unknown host, or a claimed-but-unverified domain:
                # serve nothing (Host-header allowlist).
                return json_respond(req, 404,
                                    {"status": "not_found"})
            host_reseller = claimed
        if host_reseller is not None:
            if path == "/" and method == "GET":
                return subscription_page(
                    req, conn, _sample_user(conn, host_reseller),
                    host_reseller, sample=True)
            match = re.match(r"^/api/sub/([A-Za-z0-9_-]+)$", path)
            if match and method == "GET":
                return handle_api_sub(app, req, conn, match.group(1),
                                      host_reseller=host_reseller)
            match = re.match(r"^/sub/([A-Za-z0-9_-]+)$", path)
            if match and method == "GET":
                return handle_subscription(app, req, conn,
                                           match.group(1),
                                           host_reseller=host_reseller)
            match = re.match(
                r"^/sub/([A-Za-z0-9_-]+)/register-ip$", path)
            if match and method == "POST":
                return handle_register_ip(
                    app, req, conn, match.group(1),
                    host_reseller=host_reseller)
            match = re.match(
                r"^/sales/banner/([A-Za-z0-9-]+)/([a-z_]+)$", path)
            if match and method == "GET":
                import dns_sales
                return dns_sales.handle_banner_image(
                    app, req, conn, match.group(1), match.group(2))
            if path == "/status" and method == "GET":
                return public_server_status_page(
                    app, req, conn, host_reseller["id"])
            mini = _miniapp_route(app, req, conn)
            if mini is not None:
                return mini
            if path in ("/assets/vazirmatn-var.woff2",) \
                    and method == "GET":
                return handle_font(app, req)
            return json_respond(req, 404, {"status": "not_found"})
        mini = _miniapp_route(app, req, conn)
        if mini is not None:
            return mini
        match = re.match(r"^/api/sub/([A-Za-z0-9_-]+)$", path)
        if match and method == "GET":
            return handle_api_sub(app, req, conn, match.group(1))
        match = re.match(r"^/sub/([A-Za-z0-9_-]+)$", path)
        if match and method == "GET":
            return handle_subscription(app, req, conn, match.group(1))
        match = re.match(r"^/sub/([A-Za-z0-9_-]+)/register-ip$", path)
        if match and method == "POST":
            return handle_register_ip(app, req, conn, match.group(1))
        match = re.match(
            r"^/sales/banner/([A-Za-z0-9-]+)/([a-z_]+)$", path)
        if match and method == "GET":
            import dns_sales
            return dns_sales.handle_banner_image(
                app, req, conn, match.group(1), match.group(2))
        if path == "/status" and method == "GET":
            return public_server_status_page(app, req, conn)
        if path == "/healthz" and method == "GET":
            return json_respond(req, 200, {
                "status": "ok", "panel": "RMD PANEL",
                "server_time": app.now(),
                "heartbeat_interval_seconds": HEARTBEAT_INTERVAL_SECONDS})
        if path == "/assets/rambod-panel.svg" and method == "GET":
            return handle_logo(app, req)
        if path == "/assets/vazirmatn-var.woff2" and method == "GET":
            return handle_font(app, req)
        match = re.match(r"^/lang/(en|fa)$", path)
        if match and method == "GET":
            req.lang = match.group(1)
            req.set_cookie("wpd_lang", req.lang,
                           max_age=DEFAULT_SESSION_DAYS * 86400)
            if req.host == reseller_domain(app, conn):
                target = "/reseller" if current_reseller(
                    app, req, conn) is not None else "/reseller/login"
            else:
                target = "/admin/dashboard" if is_authed(
                    app, req, conn) else "/login"
            referer = req.referer or ""
            # Only same-site paths from the referer are honoured.
            # Backslashes/control chars can turn "/\evil" into a
            # protocol-relative URL in some browsers: reject them.
            referer_path = re.sub(r"^https?://[^/\\]+", "", referer)
            if referer_path.startswith("/") and \
                    not referer_path.startswith("//") and \
                    not referer_path.startswith("/\\") and \
                    "\\" not in referer_path and \
                    not any(ord(ch) <= 32 or ord(ch) == 127
                            for ch in referer_path) and \
                    not referer_path.startswith("/lang/") and \
                    (referer_path == "/reseller"
                     or referer_path.startswith("/reseller/")) == \
                    (req.host == reseller_domain(app, conn)):
                target = referer_path
            return redirect(req, target)
        match = re.match(
            r"^/telegram/webhook/reseller/([A-Za-z0-9-]+)$", path)
        if match:
            return handle_reseller_webhook(
                app, req, conn, match.group(1))
        if path == "/telegram/webhook":
            return handle_telegram_webhook(app, req, conn)
        match = re.match(
            r"^/pay/callback/([a-z0-9_-]+)(?:/([A-Za-z0-9-]+))?$",
            path)
        if match:
            import dns_sales
            return dns_sales.handle_gateway_callback(
                app, req, conn, match.group(1),
                match.group(2) or "")
        if path in LEGACY_REMOVED_API_PATHS:
            return json_respond(req, 404, {"status": "not_found"})
        if path == "/api/node/join":
            if method != "POST":
                return api_error(req, 405, "method_not_allowed", app=app)
            return handle_api_node_join(app, req, conn)
        if path == "/api/node/heartbeat":
            if method != "POST":
                return api_error(req, 405, "method_not_allowed", app=app)
            return handle_api_node_heartbeat(app, req, conn)
        match = re.match(r"^/api/(v1|v2)/(.+)$", path)
        if match:
            if not is_admin_host:
                return json_respond(req, 404,
                                    {"status": "not_found"})
            return handle_rest_api(app, req, conn, match.group(1),
                                   match.group(2).strip("/"))
        if path == "/":
            if method != "GET":
                return json_respond(req, 404,
                                    {"status": "not_found"})
            if is_authed(app, req, conn):
                return redirect(req, "/admin/dashboard")
            return handle_landing(app, req, conn)
        if path == "/login":
            return handle_login(app, req, conn)
        if path == "/setup":
            return handle_setup(app, req, conn)
        if path == "/logout" and method == "POST":
            if not req.csrf_ok():
                return respond(req, 403, page(req, "خروج", alert_html(
                    "err", "درخواست نامعتبر است (CSRF).")))
            token = req.cookies.get("wpd_session", "")
            conn.execute("DELETE FROM sessions WHERE token_hash=?",
                         (hashlib.sha256(token.encode()).hexdigest(),))
            conn.commit()
            req.set_cookie("wpd_session", "", max_age=0)
            return redirect(req, "/login?msg=logged_out")
        if path == "/reseller/login":
            return handle_reseller_login(app, req, conn)
        if path == "/reseller/logout" and method == "POST":
            if req.csrf_ok():
                token = req.cookies.get("wpd_reseller_session", "")
                if token:
                    conn.execute(
                        "DELETE FROM reseller_sessions "
                        "WHERE token_hash=?",
                        (hashlib.sha256(token.encode()).hexdigest(),))
                    conn.commit()
                req.set_cookie("wpd_reseller_session", "", max_age=0)
            return redirect(req, "/reseller/login")
        if path == "/reseller" or path.startswith("/reseller/"):
            reseller, error = _reseller_guard(app, req, conn)
            if error is not None:
                return error
            if path in ("/reseller", "/reseller/dashboard") \
                    and method == "GET":
                return handle_reseller_dashboard(app, req, conn,
                                                 reseller)
            if path == "/reseller/wallet":
                import dns_sales
                return dns_sales.handle_reseller_wallet(
                    app, req, conn, reseller)
            if path == "/reseller/users" and method == "GET":
                return handle_reseller_users(app, req, conn, reseller)
            if path == "/reseller/users/new" and method == "POST":
                return handle_reseller_user_create(app, req, conn,
                                                   reseller)
            match = re.match(
                r"^/reseller/users/([A-Za-z0-9-]+)/"
                r"(edit|enable|disable|delete|extend|regen-reg-password|reset-usage)$", path)
            if match and method == "POST":
                return handle_reseller_user_action(
                    app, req, conn, reseller, match.group(1),
                    match.group(2))
            if path == "/reseller/nodes" and method == "GET":
                return handle_reseller_nodes(app, req, conn, reseller)
            if path == "/reseller/nodes/gateways/new" \
                    and method == "POST":
                return handle_reseller_gateway_create(
                    app, req, conn, reseller)
            match = re.match(
                r"^/reseller/nodes/gateways/([A-Za-z0-9-]+)/"
                r"(join-code|revoke-join-code|revoke-credential|"
                r"approve|reject|enable|disable)$", path)
            if match and method == "POST":
                return handle_reseller_gateway_action(
                    app, req, conn, reseller, match.group(1),
                    match.group(2))
            if path == "/reseller/nodes/logical/new" \
                    and method == "POST":
                return handle_reseller_logical_create(
                    app, req, conn, reseller)
            match = re.match(
                r"^/reseller/nodes/logical/([A-Za-z0-9-]+)/"
                r"(enable|disable)$", path)
            if match and method == "POST":
                return handle_reseller_logical_action(
                    app, req, conn, reseller, match.group(1),
                    match.group(2))
            if path == "/reseller/sales":
                import dns_sales
                return dns_sales.handle_reseller_sales(
                    app, req, conn, reseller)
            if path in ("/reseller/sales/export.csv",
                        "/reseller/sales/backup.json") \
                    and method == "GET":
                import dns_sales
                return dns_sales.handle_sales_download(
                    app, req, conn, reseller["id"],
                    "csv" if path.endswith(".csv") else "backup")
            if path == "/reseller/sales/offers/new" \
                    and method == "POST":
                import dns_sales
                return dns_sales.handle_offer_action(
                    app, req, conn, reseller["id"],
                    "/reseller/sales", None, "new")
            match = re.match(
                r"^/reseller/sales/offers/([A-Za-z0-9-]+)/"
                r"(edit|delete|toggle)$", path)
            if match and method == "POST":
                import dns_sales
                return dns_sales.handle_offer_action(
                    app, req, conn, reseller["id"],
                    "/reseller/sales", match.group(1),
                    match.group(2))
            match = re.match(
                r"^/reseller/sales/orders/([A-Za-z0-9-]+)/"
                r"(approve|reject|redeliver)$", path)
            if match and method == "POST":
                import dns_sales
                return dns_sales.handle_order_action(
                    app, req, conn, reseller["id"],
                    "/reseller/sales", match.group(1),
                    match.group(2))
            if path == "/reseller/sales/discounts/new" \
                    and method == "POST":
                import dns_sales
                return dns_sales.handle_discount_action(
                    app, req, conn, reseller["id"],
                    "/reseller/sales", None, "new")
            match = re.match(
                r"^/reseller/sales/discounts/([A-Za-z0-9-]+)/"
                r"(delete|toggle)$", path)
            if match and method == "POST":
                import dns_sales
                return dns_sales.handle_discount_action(
                    app, req, conn, reseller["id"],
                    "/reseller/sales", match.group(1),
                    match.group(2))
            if path == "/reseller/settings":
                return handle_reseller_settings(app, req, conn,
                                                reseller)
            if path == "/reseller/settings/check-domain" \
                    and method == "POST":
                if not req.csrf_ok():
                    return _reseller_user_error(
                        req, reseller, "Invalid request (CSRF).",
                        status=403)
                return handle_reseller_domain_check(app, req, conn,
                                                    reseller)
            if path == "/reseller/themes":
                if method == "POST" and not req.csrf_ok():
                    return _reseller_user_error(
                        req, reseller, "Invalid request (CSRF).",
                        status=403)
                return handle_reseller_themes(app, req, conn, reseller)
            match = re.match(
                r"^/reseller/themes/builtin/([a-z0-9-]+)/"
                r"(preview|activate)$", path)
            if match and method in ("GET", "POST"):
                if match.group(2) == "preview" and method == "GET":
                    return _builtin_preview(req, conn, reseller,
                                            match.group(1))
                if match.group(2) == "activate" and method == "POST":
                    if not req.csrf_ok():
                        return _reseller_user_error(
                            req, reseller, "Invalid request (CSRF).",
                            status=403)
                    if reseller["sub_locked"]:
                        return _reseller_user_error(
                            req, reseller,
                            "Your subscription theme is locked by "
                            "the admin.")
                    if builtin_theme(match.group(1)) is None:
                        return _reseller_user_error(
                            req, reseller, "Theme not found.",
                            status=404)
                    conn.execute(
                        "UPDATE resellers SET active_theme_id=? "
                        "WHERE id=?",
                        ("builtin:" + match.group(1), reseller["id"]))
                    conn.commit()
                    return redirect(req, "/reseller/themes?tab=builtin")
            match = re.match(
                r"^/reseller/themes/([A-Za-z0-9-]+)/"
                r"(preview|activate|export|delete|revert)$", path)
            if match and (method == "GET"
                          and match.group(2) in ("preview", "export")
                          or method == "POST"):
                if method == "POST" and not req.csrf_ok():
                    return _reseller_user_error(
                        req, reseller, "Invalid request (CSRF).",
                        status=403)
                return handle_reseller_theme_action(
                    app, req, conn, reseller, match.group(1),
                    match.group(2))
            return respond(req, 404, reseller_page(
                req, reseller, "Not found",
                alert_html("err", "Page not found."),
                csrf=req.csrf_token()))
        if path.startswith("/admin/"):
            if not is_authed(app, req, conn):
                return redirect(req, "/login")
            if admin_role_forbidden(
                    getattr(req, "admin_role", "admin"), path, method):
                lang = getattr(req, "lang", "en")
                return respond(req, 403, page(
                    req, "Forbidden" if lang == "en" else "دسترسی نیست",
                    alert_html("err",
                               "Your role does not allow this."
                               if lang == "en" else
                               "نقش شما اجازهٔ این کار را نمی‌دهد."),
                    authed=True, csrf=req.csrf_token()))
            if method == "POST" and not req.csrf_ok():
                return respond(req, 403, page(
                    req, "خطا",
                    alert_html("err", "درخواست نامعتبر است (CSRF). "
                                      "صفحه را تازه کنید."),
                    authed=True, csrf=req.csrf_token()))
            if not getattr(req, "admin_name", ""):
                req.admin_name = app.admin_username(conn)
            if method == "GET":
                # Existing saved bots connect automatically after an
                # upgrade; periodic work also runs opportunistically.
                # Both are throttled and need no manual scheduler.
                try:
                    maybe_sync_bot_webhook(app, conn)
                except Exception:
                    conn.rollback()
                maybe_process_periodic(app, conn, interval=60)
            if path in ("/admin", "/admin/dashboard") and method == "GET":
                return handle_dashboard(app, req, conn)
            if path == "/admin/update":
                return handle_panel_update(app, req, conn)
            if path == "/admin/sales":
                import dns_sales
                return dns_sales.handle_admin_sales(app, req, conn)
            if path in ("/admin/sales/export.csv",
                        "/admin/sales/backup.json") \
                    and method == "GET":
                import dns_sales
                return dns_sales.handle_sales_download(
                    app, req, conn, "main",
                    "csv" if path.endswith(".csv") else "backup")
            if path == "/admin/sales/offers/new" \
                    and method == "POST":
                import dns_sales
                return dns_sales.handle_offer_action(
                    app, req, conn, "main", "/admin/sales", None,
                    "new")
            match = re.match(
                r"^/admin/sales/offers/([A-Za-z0-9-]+)/"
                r"(edit|delete|toggle)$", path)
            if match and method == "POST":
                import dns_sales
                return dns_sales.handle_offer_action(
                    app, req, conn, "main", "/admin/sales",
                    match.group(1), match.group(2))
            match = re.match(
                r"^/admin/sales/orders/([A-Za-z0-9-]+)/"
                r"(approve|reject|redeliver)$", path)
            if match and method == "POST":
                import dns_sales
                return dns_sales.handle_order_action(
                    app, req, conn, "main", "/admin/sales",
                    match.group(1), match.group(2))
            if path == "/admin/sales/discounts/new" \
                    and method == "POST":
                import dns_sales
                return dns_sales.handle_discount_action(
                    app, req, conn, "main", "/admin/sales", None,
                    "new")
            match = re.match(
                r"^/admin/sales/discounts/([A-Za-z0-9-]+)/"
                r"(delete|toggle)$", path)
            if match and method == "POST":
                import dns_sales
                return dns_sales.handle_discount_action(
                    app, req, conn, "main", "/admin/sales",
                    match.group(1), match.group(2))
            if path == "/admin/nodes" and method == "GET":
                return handle_nodes(app, req, conn)
            if path == "/admin/nodes/gateways/new" and method == "POST":
                return handle_gateway_create(app, req, conn)
            match = re.match(
                r"^/admin/nodes/gateways/([A-Za-z0-9-]+)/"
                r"(join-code|revoke-join-code|revoke-credential|rotate-credential|update-directive|update-latest|approve|reject|enable|"
                r"disable|delete)$", path)
            if match and method == "POST":
                return handle_gateway_action(app, req, conn,
                                             match.group(1),
                                             match.group(2))
            if path == "/admin/nodes/logical/new" and method == "POST":
                return handle_logical_node_create(app, req, conn)
            match = re.match(
                r"^/admin/nodes/logical/([A-Za-z0-9-]+)/"
                r"(edit|enable|disable|delete)$", path)
            if match and method == "POST":
                return handle_logical_node_action(app, req, conn,
                                                  match.group(1),
                                                  match.group(2))
            if path == "/admin/nodes/users/new" and method == "POST":
                return handle_node_user_create(app, req, conn)
            match = re.match(
                r"^/admin/nodes/users/([A-Za-z0-9-]+)/"
                r"(edit|enable|disable|delete|extend|regen-reg-password|reset-usage)$", path)
            if match and method == "POST":
                return handle_node_user_action(app, req, conn,
                                               match.group(1),
                                               match.group(2))
            if path == "/admin/users" and method == "GET":
                return handle_admin_users(app, req, conn)
            if path == "/admin/resellers" and method == "GET":
                return handle_resellers(app, req, conn)
            if path == "/admin/resellers/new" and method == "POST":
                return handle_reseller_create(app, req, conn)
            match = re.match(
                r"^/admin/resellers/([A-Za-z0-9-]+)/"
                r"(edit|enable|disable|delete|reset-theme|lock|wallet-charge|"
                r"unlock|check-domain|revoke-sessions)$", path)
            if match and method == "POST":
                return handle_reseller_action(app, req, conn,
                                              match.group(1),
                                              match.group(2))
            match = re.match(
                r"^/admin/resellers/([A-Za-z0-9-]+)/"
                r"(preview|settings)$", path)
            if match and method == "GET":
                return handle_reseller_action(app, req, conn,
                                              match.group(1),
                                              match.group(2))
            if path == "/admin/themes":
                return handle_admin_themes(app, req, conn)
            match = re.match(
                r"^/admin/themes/builtin/([a-z0-9-]+)/"
                r"(preview|activate)$", path)
            if match:
                if match.group(2) == "preview" and method == "GET":
                    return _builtin_preview(req, conn, None,
                                            match.group(1))
                if match.group(2) == "activate" and method == "POST":
                    if builtin_theme(match.group(1)) is None:
                        return _nodes_error(req, "Theme not found.",
                                            status=404)
                    set_setting(conn, "active_sub_theme_id",
                                "builtin:" + match.group(1))
                    conn.commit()
                    return redirect(req, "/admin/themes?tab=builtin")
            if path == "/admin/themes/assign" and method == "POST":
                target = get_reseller(
                    conn, (req.form.get("reseller_id") or "").strip())
                theme_id = (req.form.get("theme_id") or "").strip()
                if target is None or (theme_id and not (
                        theme_id.startswith("builtin:")
                        and builtin_theme(theme_id.split(":", 1)[1]))):
                    return _nodes_error(req, "Invalid assignment.")
                conn.execute(
                    "UPDATE resellers SET active_theme_id=?,"
                    "sub_locked=? WHERE id=?",
                    (theme_id, 1 if req.form.get("lock") else
                     target["sub_locked"], target["id"]))
                conn.commit()
                return redirect(req, "/admin/themes?tab=builtin")
            match = re.match(
                r"^/admin/themes/reseller/([A-Za-z0-9-]+)/"
                r"(preview|disable|delete)$", path)
            if match and method in ("GET", "POST"):
                theme = conn.execute(
                    "SELECT * FROM sub_themes WHERE id=? AND "
                    "owner_type='reseller'",
                    (match.group(1),)).fetchone()
                if theme is None:
                    return _nodes_error(req, "Theme not found.",
                                        status=404)
                if match.group(2) == "preview" and method == "GET":
                    owner = get_reseller(conn, theme["reseller_id"])
                    values = subscription_values(
                        conn, _sample_user(conn, owner), owner, req)
                    return respond(
                        req, 200, render_theme_tokens(
                            theme["html"], values).encode("utf-8"),
                        extra_headers=[(
                            "Content-Security-Policy",
                            "sandbox; default-src 'none'; "
                            "style-src 'unsafe-inline'; "
                            "img-src data:; font-src 'self' data:; "
                            "form-action 'self'")])
                if method == "POST" and match.group(2) == "disable":
                    conn.execute(
                        "UPDATE resellers SET active_theme_id='' "
                        "WHERE id=? AND active_theme_id=?",
                        (theme["reseller_id"], theme["id"]))
                    conn.commit()
                    return redirect(req, "/admin/themes?tab=import")
                if method == "POST" and match.group(2) == "delete":
                    conn.execute(
                        "UPDATE resellers SET active_theme_id='' "
                        "WHERE active_theme_id=?", (theme["id"],))
                    conn.execute("DELETE FROM sub_themes WHERE id=?",
                                 (theme["id"],))
                    conn.commit()
                    return redirect(req, "/admin/themes?tab=import")
            match = re.match(
                r"^/admin/themes/([A-Za-z0-9-]+)/"
                r"(preview|activate|export|delete|revert)$", path)
            if match and (method == "GET"
                          and match.group(2) in ("preview", "export")
                          or method == "POST"):
                return handle_admin_theme_action(
                    app, req, conn, match.group(1), match.group(2))
            if path == "/admin/bot":
                return handle_bot_settings(app, req, conn)
            if path == "/admin/bot/connect-code" and method == "POST":
                return handle_bot_connect_code(app, req, conn)
            if path == "/admin/bot/test-connection" and method == "POST":
                return handle_bot_test_connection(app, req, conn)
            if path in ("/admin/system", "/admin/settings") \
                    and method == "GET":
                if req.query.get("tab") == "bot":
                    return handle_bot_settings(app, req, conn)
                return handle_system(app, req, conn)
            if path == "/admin/settings/neon" and method == "POST":
                return handle_neon_save(app, req, conn)
            if path == "/admin/settings/general" and method == "POST":
                return handle_general_settings(app, req, conn)
            if path == "/admin/settings/plan-rules" and method == "POST":
                return handle_plan_rules_settings(app, req, conn)
            if path == "/admin/settings/account" and method == "POST":
                return handle_account_settings(app, req, conn)
            if path == "/admin/settings/totp/setup" and method == "POST":
                return handle_totp_setup(app, req, conn)
            if path == "/admin/settings/totp/enable" and method == "POST":
                return handle_totp_enable(app, req, conn)
            if path == "/admin/settings/totp/disable" \
                    and method == "POST":
                return handle_totp_disable(app, req, conn)
            if path == "/admin/settings/revoke-sessions" \
                    and method == "POST":
                return handle_revoke_sessions(app, req, conn)
            if path == "/admin/settings/backup" and method == "POST":
                return handle_backup_settings(app, req, conn)
            if path == "/admin/backup/send-telegram" and method == "POST":
                return handle_backup_send(app, req, conn)
            if path == "/admin/backup/verify" and method == "POST":
                return handle_backup_verify(app, req, conn)
            if path == "/admin/backup/restore" and method == "POST":
                return handle_backup_restore(app, req, conn)
            match = re.match(
                r"^/admin/advanced/guide/([A-Za-z0-9-]+)$", path)
            if match and method == "POST":
                return handle_advanced_action(
                    app, req, conn, "guide", match.group(1))
            match = re.match(
                r"^/admin/advanced/(admins|api-key-regen|"
                r"unlock-lockout|security|branding|portal|rules|"
                r"cache-clear)$", path)
            if match and method == "POST":
                return handle_advanced_action(
                    app, req, conn, match.group(1))
            if path == "/admin/backup/download" and method == "GET":
                return handle_backup_download(app, req, conn)
            if path == "/admin/reminders/process" and method == "POST":
                return handle_reminders_process(app, req, conn)
            match = re.match(
                r"^/admin/export/(sales_orders|backup)\.(csv|json)$", path)
            if match and method == "GET":
                return handle_export(app, req, conn, match.group(1),
                                     match.group(2))
            return respond(req, 404, page(req, "پیدا نشد", alert_html(
                "err", "صفحه پیدا نشد."), authed=True,
                csrf=req.csrf_token()))
        return respond(req, 404, page(req, "پیدا نشد", alert_html(
            "err", "صفحه پیدا نشد.")))
    finally:
        conn.close()


def create_app(overrides=None):
    app = PanelApp(load_config(overrides))

    def wsgi(environ, start_response):
        req = Request(app, environ)
        status, headers, body = dispatch(app, req)
        start_response(status, headers)
        return [body]

    wsgi.panel_app = app  # for tests/tools
    return wsgi


class _LazyApplication:
    """WSGI entry point that builds the real app on first request, so
    importing this module (tests/tools) has no
    filesystem side effects."""

    def __init__(self):
        self._app = None

    def __call__(self, environ, start_response):
        if self._app is None:
            self._app = create_app()
        return self._app(environ, start_response)


application = _LazyApplication()

if __name__ == "__main__":
    # Local development only — on cPanel, Passenger serves `application`.
    from wsgiref.simple_server import make_server
    port = int(os.environ.get("PORT", "8000"))
    print("RMD PANEL dev server on http://127.0.0.1:%d" % port)
    make_server("127.0.0.1", port, application).serve_forever()
