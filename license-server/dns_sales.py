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

import hashlib
import hmac
import html
import json
import re
import secrets
import time
import uuid

import app as master

MAIN = "main"
GB = 1024 ** 3

DEFAULT_RULES_FA = (
    "قوانین خرید:\n"
    "• پرداخت فقط کارت‌به‌کارت و تأیید دستی است؛ رسید را همین‌جا "
    "بفرستید.\n"
    "• اشتراک برای استفادهٔ شخصی است و انتقال آن به دیگران مجاز "
    "نیست.\n"
    "• بعد از تأیید رسید، اشتراک به‌صورت خودکار فعال و تحویل "
    "می‌شود.\n"
    "• در صورت رد رسید، دلیل اعلام می‌شود و می‌توانید رسید جدید "
    "بفرستید.")
DEFAULT_RULES_EN = (
    "Purchase rules:\n"
    "• Payment is card-to-card with manual approval; send the "
    "receipt here.\n"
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
    "• IP من عوض شد؟ همان لینک اشتراک را باز کنید و دوباره ثبت IP "
    "کنید.\n"
    "• تمدید چطور است؟ از دکمهٔ «تمدید» در همین ربات.")
DEFAULT_FAQ_EN = (
    "FAQ:\n"
    "• How do I connect? Open your subscription link, enter the IP "
    "registration password, press “Register my IP”, then set the "
    "shown DNS on your device/router.\n"
    "• My IP changed? Open the same link and register again.\n"
    "• Renewal? Use the Renew button in this bot.")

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


def grouped_card(card):
    digits = re.sub(r"\D", "", str(card or ""))
    return " ".join(digits[i:i + 4] for i in range(0, len(digits), 4))


def valid_card(card):
    digits = re.sub(r"\D", "", str(card or ""))
    return len(digits) == 16 and digits.isdigit()


def order_code(order_id):
    return "RMD-" + str(order_id or "")[:8].upper()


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
        "admin_id": str(bot.get("destinations", {}).get("orders")
                        or bot.get("manager_chat_id") or ""),
        "trial_days": master.get_int_setting(
            conn, "dns_sales_trial_days", 0, 0, 30),
        "trial_plan": master.normalize_plan(master.get_setting(
            conn, "dns_sales_trial_plan", "gaming")) or "gaming",
        "default_node_id": master.get_setting(
            conn, "dns_sales_default_node_id", ""),
        "brand": "RMD PANEL",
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
        "admin_id": str(reseller["bot_admin_telegram_id"] or ""),
        "trial_days": int(reseller["bot_trial_days"] or 0),
        "trial_plan": master.normalize_plan(
            reseller["bot_trial_plan"]) or "gaming",
        "default_node_id": "",
        "brand": reseller["brand_name"] or reseller["name"] or
        "RMD PANEL",
        "reseller": reseller,
    }


def settings_for(app, conn, scope):
    if scope == MAIN:
        return main_settings(app, conn)
    reseller = master.get_reseller(conn, scope)
    if reseller is None:
        return None
    return reseller_settings(app, conn, reseller)


def _clean_legacy_text(value):
    """Exact old license-shop welcome defaults become the new DNS
    welcome; any custom text is returned untouched."""
    text = (value or "").strip()
    if text in master.LEGACY_WELCOME_FA:
        return master.BOT_TEXT_DEFAULTS["welcome_fa"]
    if text in master.LEGACY_WELCOME_EN:
        return master.BOT_TEXT_DEFAULTS["welcome_en"]
    return value or ""


def rules_text(settings, lang):
    custom = _clean_legacy_text(settings.get("rules")).strip()
    if custom:
        return custom
    return DEFAULT_RULES_FA if lang == "fa" else DEFAULT_RULES_EN


def faq_text(settings, lang):
    custom = _clean_legacy_text(settings.get("faq")).strip()
    if custom:
        return custom
    return DEFAULT_FAQ_FA if lang == "fa" else DEFAULT_FAQ_EN


def welcome_text(settings, lang):
    custom = _clean_legacy_text(settings.get("welcome")).strip()
    if custom:
        return custom
    if lang == "fa":
        return "سلام! به ربات فروش %s خوش آمدید." % settings["brand"]
    return "Hello! Welcome to the %s sales bot." % settings["brand"]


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


def offer_summary(offer, lang="fa"):
    parts = [offer_title(offer, lang),
             master.duration_text(offer["duration_months"],
                                  offer["duration_days"], lang)]
    if offer["kind"] == "dns":
        parts.append(master.plan_label(offer["plan"], lang))
        cap = int(offer["traffic_cap_bytes"] or 0)
        parts.append(("%s GB" % (cap // GB)) if cap else
                     ("نامحدود" if lang == "fa" else "unlimited"))
    else:
        if offer["max_users"]:
            parts.append(("%d کاربر" % offer["max_users"])
                         if lang == "fa" else
                         ("%d users" % offer["max_users"]))
        cap = int(offer["traffic_cap_bytes"] or 0)
        if cap:
            parts.append("%s GB" % (cap // GB))
        plans = master.normalize_allowed_plans(
            offer["allowed_plans"], fallback=offer["plan"])
        parts.append(master.plan_labels(plans, lang))
    parts.append(fmt_price(offer["price"], lang))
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
        except ValueError:
            return -1
        if value < 0:
            return -1
        return min(value, maximum)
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
    months = _int("duration_months", 120)
    days = _int("duration_days", 3650)
    if months < 0 or days < 0:
        return None, "duration"
    if months == 0 and days == 0:
        return None, "duration"
    price = _int("price")
    if price <= 0:
        return None, "price"
    try:
        cap_gb = float(_norm(form.get("traffic_cap_gb"))
                       .replace(",", "") or 0)
    except ValueError:
        return None, "traffic_cap"
    if cap_gb < 0:
        return None, "traffic_cap"
    raw_clients = _norm(form.get("max_clients") or "1")
    if not raw_clients.isdigit():
        return None, "max_clients"
    max_clients = int(raw_clients)
    if max_clients < 1 or max_clients > 10 ** 6:
        return None, "max_clients"
    return {
        "owner": owner, "kind": kind,
        "title_fa": title_fa, "title_en": title_en,
        "plan": plan, "allowed_plans": json.dumps(allowed),
        "duration_months": months, "duration_days": days,
        "traffic_cap_bytes": int(cap_gb * GB),
        "max_users": max(0, _int("max_users", 10 ** 6)),
        "max_clients": max_clients,
        "price": price,
        "enabled": 1 if form.get("enabled") else 0,
        "sort": _int("sort", 100000),
    }, None


def save_offer(conn, values, offer_id=None, now=None):
    now = int(now or time.time())
    if offer_id:
        conn.execute(
            "UPDATE sales_offers SET title_fa=?,title_en=?,plan=?,"
            "allowed_plans=?,duration_months=?,duration_days=?,"
            "traffic_cap_bytes=?,max_users=?,max_clients=?,price=?,"
            "enabled=?,sort=?,updated_at=? WHERE id=? AND owner=?",
            (values["title_fa"], values["title_en"], values["plan"],
             values["allowed_plans"], values["duration_months"],
             values["duration_days"], values["traffic_cap_bytes"],
             values["max_users"], values["max_clients"],
             values["price"], values["enabled"], values["sort"], now,
             offer_id, values["owner"]))
        return offer_id
    offer_id = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO sales_offers(id,owner,kind,title_fa,title_en,"
        "plan,allowed_plans,duration_months,duration_days,"
        "traffic_cap_bytes,max_users,max_clients,price,enabled,sort,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,"
        "?,?,?,?)",
        (offer_id, values["owner"], values["kind"],
         values["title_fa"], values["title_en"], values["plan"],
         values["allowed_plans"], values["duration_months"],
         values["duration_days"], values["traffic_cap_bytes"],
         values["max_users"], values["max_clients"], values["price"],
         values["enabled"], values["sort"], now, now))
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
    raise ProvisionError("username allocation failed")


def _check_reseller_caps(conn, reseller, values, existing_user_id=None):
    err = master._reseller_check_user_values(
        None, conn, reseller, values["node_id"], values,
        existing_user_id=existing_user_id)
    if err:
        raise ProvisionError(err)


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
        months, days, cap, max_clients = 0, int(trial_days), 0, 0
        if owner != MAIN:
            _r = master.get_reseller(conn, owner)
            if _r is not None:
                allowed = master.reseller_allowed_plans(_r)
                if plan not in allowed:
                    raise ProvisionError(
                        "plan not allowed for reseller")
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
        if reseller is None or not master.reseller_active(reseller,
                                                          now):
            raise ProvisionError("reseller inactive")
        if plan not in master.reseller_allowed_plans(reseller):
            raise ProvisionError("plan not allowed for reseller")

    if renew_user_id:
        user = master.get_node_user(conn, renew_user_id)
        if user is None or (user["reseller_id"] or MAIN) != owner \
                and not (owner == MAIN and not user["reseller_id"]):
            raise ProvisionError("subscription not found")
        if str(user["telegram_user_id"] or "") != \
                str(telegram_user_id):
            raise ProvisionError("subscription belongs to another "
                                 "buyer")
        base = max(now, int(user["expires_at"] or 0))
        expires = master.add_duration(base, months, days)
        values = {"node_id": user["node_id"], "plan": plan,
                  "traffic_cap_bytes": cap or
                  int(user["traffic_cap_bytes"] or 0),
                  "expires_at": expires}
        if reseller is not None:
            _check_reseller_caps(conn, reseller, values,
                                 existing_user_id=user["id"])
            expires = values["expires_at"]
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
        return master.get_node_user(conn, user["id"])

    nodes = _candidate_nodes(
        conn, owner, plan,
        (settings or {}).get("default_node_id", ""))
    if not nodes:
        raise ProvisionError("no node available")
    expires = master.add_duration(now, months, days)
    last_err = None
    for node in nodes:
        values = {"node_id": node["id"], "plan": plan,
                  "traffic_cap_bytes": cap, "expires_at": expires}
        try:
            if reseller is not None:
                _check_reseller_caps(conn, reseller, values)
        except ProvisionError as exc:
            last_err = exc
            continue
        user_id = uuid.uuid4().hex
        username = _unique_username(conn, node["id"])
        conn.execute(
            "INSERT INTO node_users(id,node_id,customer,username,"
            "plan,registered_ip,traffic_cap_bytes,max_clients,"
            "expires_at,enabled,reseller_id,telegram_user_id,source,"
            "created_at,updated_at) VALUES(?,?,?,?,?,'',?,?,?,1,?,"
            "?,'bot',?,?)",
            (user_id, node["id"],
             ("@" + telegram_username) if telegram_username else
             str(telegram_user_id), username, plan,
             values["traffic_cap_bytes"], max_clients,
             values["expires_at"],
             "" if owner == MAIN else owner,
             str(telegram_user_id), now, now))
        master.bump_gateway_config(conn, node["gateway_id"], now)
        return master.get_node_user(conn, user_id)
    raise last_err or ProvisionError("no node available")


def provision_reseller(app, conn, offer, telegram_user_id,
                       telegram_username="", renew_reseller_id="",
                       now=None):
    """Create or renew a reseller account from a main-bot order.

    Returns (reseller_row, username, password_or_None). The password
    is only returned for a fresh account (or a reset when the old
    account was disabled/expired and has no usable login). Caller
    commits.
    """
    now = int(now or app.now())
    months = int(offer["duration_months"] or 0)
    days = int(offer["duration_days"] or 0)
    allowed = master.normalize_allowed_plans(
        offer["allowed_plans"], fallback=offer["plan"])
    if renew_reseller_id:
        reseller = master.get_reseller(conn, renew_reseller_id)
        if reseller is None or str(
                reseller["telegram_user_id"] or "") != \
                str(telegram_user_id):
            raise ProvisionError("reseller account not found")
        base = max(now, int(reseller["expires_at"] or 0))
        expires = master.add_duration(base, months, days)
        conn.execute(
            "UPDATE resellers SET max_users=?,"
            "traffic_cap_bytes=?,allowed_plans=?,expires_at=?,"
            "updated_at=? WHERE id=?",
            (int(offer["max_users"] or 0) or
             int(reseller["max_users"] or 0),
             int(offer["traffic_cap_bytes"] or 0) or
             int(reseller["traffic_cap_bytes"] or 0),
             json.dumps(allowed), expires, now, reseller["id"]))
        return master.get_reseller(conn, reseller["id"]), \
            reseller["username"], None
    existing = conn.execute(
        "SELECT * FROM resellers WHERE telegram_user_id=? AND "
        "telegram_user_id<>'' ORDER BY created_at LIMIT 1",
        (str(telegram_user_id),)).fetchone()
    if existing is not None:
        # One account per buyer: a second purchase renews it.
        return provision_reseller(
            app, conn, offer, telegram_user_id, telegram_username,
            renew_reseller_id=existing["id"], now=now)
    username = "rs-" + secrets.token_hex(4)
    while conn.execute("SELECT 1 FROM resellers WHERE username=?",
                       (username,)).fetchone():
        username = "rs-" + secrets.token_hex(4)
    password = secrets.token_urlsafe(12)
    reseller_id = uuid.uuid4().hex
    expires = master.add_duration(now, months, days)
    conn.execute(
        "INSERT INTO resellers(id,username,password_hash,name,"
        "brand_name,enabled,max_users,traffic_cap_bytes,expires_at,"
        "allowed_plans,telegram_user_id,created_at,updated_at) "
        "VALUES(?,?,?,?,?,1,?,?,?,?,?,?,?)",
        (reseller_id, username, master.hash_password(password),
         ("@" + telegram_username) if telegram_username else "",
         "", int(offer["max_users"] or 0),
         int(offer["traffic_cap_bytes"] or 0), expires,
         json.dumps(allowed), str(telegram_user_id), now, now))
    # A bought reseller must be able to sell immediately: assign all
    # currently enabled logical nodes (admin can narrow later).
    conn.execute(
        "INSERT OR IGNORE INTO reseller_nodes(reseller_id,node_id) "
        "SELECT ?, n.id FROM nodes n JOIN gateways g "
        "ON g.id=n.gateway_id WHERE n.enabled=1 AND g.enabled=1 "
        "AND g.approval_status='approved' "
        "AND g.owner_reseller_id=''", (reseller_id,))
    return master.get_reseller(conn, reseller_id), username, password


def subscription_url(app, conn, user, owner):
    token = master.ensure_user_sub_token(app, conn, user)
    return master.subscription_url(
        app, conn, user, token,
        reseller_id="" if owner == MAIN else owner)


def dns_delivery_text(app, conn, user, owner, lang="fa"):
    url = subscription_url(app, conn, user, owner)
    password = master.ensure_user_reg_password(app, conn, user)
    node = master.get_logical_node(conn, user["node_id"])
    gateway = master.get_gateway(conn, node["gateway_id"]) \
        if node else None
    dns_addr = ""
    if gateway:
        dns_addr = gateway["domain"] or gateway["server_ip"] or \
            gateway["last_reported_ip"] or ""
    expires = master.fmt_ts(user["expires_at"]) \
        if user["expires_at"] else "—"
    cap = int(user["traffic_cap_bytes"] or 0)
    cap_text = ("%s GB" % (cap // GB)) if cap else \
        ("نامحدود" if lang == "fa" else "unlimited")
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
            "رمز ثبت IP: <code>%s</code>" % esc(password),
            "تعداد IP قابل ثبت: %d" % max(
                1, int(user["max_clients"] or 1)),
        ]
        if dns_addr:
            lines += ["", "DNS: <code>%s</code>" % esc(dns_addr)]
        lines += ["",
                  "لینک اشتراک را باز کنید، رمز ثبت IP را وارد کنید "
                  "و «ثبت IP من» را بزنید؛ سپس DNS را روی دستگاه "
                  "تنظیم کنید."]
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
            "IP registration password: <code>%s</code>"
            % esc(password),
            "IPs you can register: %d" % max(
                1, int(user["max_clients"] or 1)),
        ]
        if dns_addr:
            lines += ["", "DNS: <code>%s</code>" % esc(dns_addr)]
        lines += ["",
                  "Open the link, enter the registration password "
                  "and press “Register my IP”, then set the DNS on "
                  "your device."]
    return "\n".join(lines)


def reseller_delivery_text(app, conn, reseller, username, password,
                           lang="fa"):
    # Resellers sign in on their own subdomain, never the admin one.
    url = master.reseller_login_url(app, conn)
    expires = master.fmt_ts(reseller["expires_at"]) \
        if reseller["expires_at"] else "—"
    if lang == "fa":
        lines = ["✅ حساب نمایندگی شما فعال شد.",
                 "آدرس پنل: %s" % esc(url),
                 "نام کاربری: <code>%s</code>" % esc(username)]
        if password:
            lines.append("رمز عبور: <code>%s</code>" % esc(password))
            lines.append("رمز را همین حالا ذخیره کنید و بعد از ورود "
                         "تغییر دهید.")
        else:
            lines.append("رمز عبور قبلی شما بدون تغییر است.")
        lines.append("انقضا: %s" % esc(expires))
        if reseller["max_users"]:
            lines.append("سقف کاربر: %d" % reseller["max_users"])
    else:
        lines = ["✅ Your reseller account is active.",
                 "Panel: %s" % esc(url),
                 "Username: <code>%s</code>" % esc(username)]
        if password:
            lines.append("Password: <code>%s</code>" % esc(password))
            lines.append("Save it now and change it after login.")
        else:
            lines.append("Your previous password is unchanged.")
        lines.append("Expires: %s" % esc(expires))
        if reseller["max_users"]:
            lines.append("User cap: %d" % reseller["max_users"])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# orders
# ---------------------------------------------------------------------------

def create_order(conn, owner, offer, telegram_user_id,
                 telegram_username, receipt_file_id="",
                 receipt_kind="", receipt_text="",
                 renew_user_id="", renew_reseller_id="", now=None):
    now = int(now or time.time())
    order_id = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO sales_orders(id,owner,kind,offer_id,offer_title,"
        "offer_snapshot,telegram_user_id,telegram_username,price,status,"
        "receipt_file_id,receipt_kind,receipt_text,renew_user_id,"
        "renew_reseller_id,created_at,updated_at) VALUES(?,?,?,?,?,"
        "?,?,?,?,'pending',?,?,?,?,?,?,?)",
        (order_id, owner, offer["kind"], offer["id"],
         offer_title(offer, "fa"),
         json.dumps(dict(dict(offer), plan="gaming",
                         allowed_plans=json.dumps(
                             master.normalize_allowed_plans(
                                 dict(offer).get("allowed_plans"),
                                 fallback="gaming")))),
         str(telegram_user_id),
         telegram_username or "", int(offer["price"] or 0),
         receipt_file_id, receipt_kind, (receipt_text or "")[:2000],
         renew_user_id, renew_reseller_id, now, now))
    return get_order(conn, order_id)


def get_order(conn, order_id):
    return conn.execute("SELECT * FROM sales_orders WHERE id=?",
                        (order_id,)).fetchone()


def approve_order(app, conn, order_id, decided_by, lang="fa",
                  now=None):
    """Approve + provision atomically. Returns (order, delivery_text).

    Idempotent: approving an already-approved order returns its
    delivery text again without provisioning twice. Caller commits
    and sends the delivery text to the buyer.
    """
    now = int(now or app.now())
    order = get_order(conn, order_id)
    if order is None:
        raise ProvisionError("order not found")
    if order["status"] == "approved":
        return order, _redelivery_text(app, conn, order, lang)
    if order["status"] != "pending":
        raise ProvisionError("order is not pending")
    claim = conn.execute(
        "UPDATE sales_orders SET decided_by=? WHERE id=? AND "
        "status='pending' AND (decided_by='' OR decided_by IS NULL)",
        (decided_by, order_id))
    if claim.rowcount == 0:
        raise ProvisionError("order is being approved")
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
        raise ProvisionError("offer no longer exists")
    owner = order["owner"]
    try:
        return _approve_claimed(app, conn, order, offer, owner,
                                decided_by, lang, now)
    except Exception:
        conn.execute(
            "UPDATE sales_orders SET decided_by='' WHERE id=? AND "
            "status='pending'", (order_id,))
        raise


def _approve_claimed(app, conn, order, offer, owner, decided_by,
                     lang, now):
    order_id = order["id"]
    if order["kind"] == "reseller":
        if owner != MAIN:
            raise ProvisionError("reseller sales are main-bot only")
        reseller, username, password = provision_reseller(
            app, conn, offer, order["telegram_user_id"],
            order["telegram_username"],
            renew_reseller_id=order["renew_reseller_id"], now=now)
        conn.execute(
            "UPDATE sales_orders SET status='approved',"
            "provisioned_reseller_id=?,decided_by=?,decided_at=?,"
            "updated_at=? WHERE id=? AND status='pending'",
            (reseller["id"], decided_by, now, now, order_id))
        text = reseller_delivery_text(app, conn, reseller, username,
                                      password, lang)
    else:
        user = provision_dns(
            app, conn, owner, offer, order["telegram_user_id"],
            order["telegram_username"],
            renew_user_id=order["renew_user_id"], now=now)
        conn.execute(
            "UPDATE sales_orders SET status='approved',"
            "provisioned_user_id=?,decided_by=?,decided_at=?,"
            "updated_at=? WHERE id=? AND status='pending'",
            (user["id"], decided_by, now, now, order_id))
        text = dns_delivery_text(app, conn, user, owner, lang)
    return get_order(conn, order_id), text


def _redelivery_text(app, conn, order, lang):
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
    now = int(now or time.time())
    if reason not in REJECT_REASONS:
        reason = "other"
    cur = conn.execute(
        "UPDATE sales_orders SET status='rejected',reject_reason=?,"
        "decided_by=?,decided_at=?,updated_at=? WHERE id=? AND "
        "status='pending'",
        (reason, decided_by, now, now, order_id))
    return cur.rowcount > 0


def resubmit_receipt(conn, order_id, telegram_user_id,
                     receipt_file_id="", receipt_kind="",
                     receipt_text="", now=None):
    """Buyer sends a new receipt for a rejected order -> pending."""
    now = int(now or time.time())
    cur = conn.execute(
        "UPDATE sales_orders SET status='pending',receipt_file_id=?,"
        "receipt_kind=?,receipt_text=?,reject_reason='',"
        "receipt_resubmits=receipt_resubmits+1,decided_by='',"
        "decided_at=NULL,updated_at=? WHERE id=? AND "
        "telegram_user_id=? AND status='rejected'",
        (receipt_file_id, receipt_kind, (receipt_text or "")[:2000],
         now, order_id, str(telegram_user_id)))
    return cur.rowcount > 0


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
    return {"orders": row["orders"] or 0,
            "pending": row["pending"] or 0,
            "revenue": row["revenue"] or 0,
            "approved": row["approved"] or 0}


# ---------------------------------------------------------------------------
# Telegram bot engine (one instance per scope)
# ---------------------------------------------------------------------------

def btn(text, data):
    return {"text": text, "callback_data": data}


def kb(*rows):
    return {"inline_keyboard": [list(r) for r in rows if r]}


T = {
    "buy_dns": ("🛒 خرید اشتراک DNS", "🛒 Buy DNS subscription"),
    "buy_reseller": ("👑 خرید حساب نمایندگی", "👑 Buy reseller account"),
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
}


def tr(lang, key):
    fa, en = T[key]
    return fa if lang == "fa" else en


class DnsSalesBot:
    """Sales bot for one scope ('main' or a reseller id)."""

    def __init__(self, app, scope, transport=None):
        self.app = app
        self.scope = scope
        self.transport = transport

    # -- plumbing ------------------------------------------------------
    def api(self, token, method, payload, timeout=15):
        return master.telegram_api_call(
            token, method, payload, timeout=timeout,
            transport=self.transport)

    def send(self, token, chat_id, text, markup=None):
        payload = {"chat_id": chat_id, "text": text,
                   "parse_mode": "HTML"}
        if markup is not None:
            payload["reply_markup"] = markup
        return self.api(token, "sendMessage", payload)

    def present(self, token, chat_id, text, markup=None,
                message_id=None):
        if message_id:
            try:
                self.api(token, "editMessageText", {
                    "chat_id": chat_id, "message_id": message_id,
                    "text": text, "parse_mode": "HTML",
                    "reply_markup": markup or
                    {"inline_keyboard": []}})
                return
            except RuntimeError as exc:
                if "not modified" in str(exc).lower():
                    return
        self.send(token, chat_id, text, markup)

    def answer(self, token, callback_id, text=""):
        try:
            self.api(token, "answerCallbackQuery",
                     {"callback_query_id": callback_id, "text": text})
        except RuntimeError:
            pass

    # -- users / sessions ----------------------------------------------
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
        return self.get_user(conn, user_id, username)["lang"] or "fa"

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

    def is_admin(self, settings, user_id):
        return bool(settings.get("admin_id")) and \
            str(user_id) == str(settings["admin_id"])

    def is_blocked(self, conn, user_id, username=""):
        row = self.get_user(conn, user_id, username)
        if row["blocked"]:
            return True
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

    # -- screens ---------------------------------------------------------
    def show_rules(self, conn, settings, token, chat_id, lang,
                   message_id=None):
        text = "%s\n\n%s" % (esc(welcome_text(settings, lang)),
                             esc(rules_text(settings, lang)[:3500]))
        other = "en" if lang == "fa" else "fa"
        markup = kb(
            [btn(tr(lang, "accept"), "ds:rules:accept")],
            [btn("🇬🇧 English" if other == "en" else "🇮🇷 فارسی",
                 "ds:lang:" + other)])
        self.present(token, chat_id, text, markup, message_id)

    def menu_markup(self, conn, settings, lang, user_id):
        rows = [[btn(tr(lang, "buy_dns"), "ds:offers:dns")]]
        if self.scope == MAIN and list_offers(
                conn, MAIN, "reseller", enabled_only=True):
            rows.append([btn(tr(lang, "buy_reseller"),
                             "ds:offers:reseller")])
        second = []
        if int(settings.get("trial_days") or 0) > 0:
            second.append(btn(tr(lang, "trial"), "ds:trial"))
        second.append(btn(tr(lang, "my_subs"), "ds:mysubs"))
        rows.append(second)
        rows.append([btn(tr(lang, "renew"), "ds:renew"),
                     btn(tr(lang, "orders"), "ds:orders")])
        rows.append([btn(tr(lang, "faq"), "ds:faq"),
                     btn(tr(lang, "support"), "ds:support")])
        rows.append([btn(tr(lang, "rules"), "ds:rules"),
                     btn("🇬🇧 English" if lang == "fa"
                         else "🇮🇷 فارسی",
                         "ds:lang:" + ("en" if lang == "fa"
                                       else "fa"))])
        if self.is_admin(settings, user_id):
            rows.append([btn(tr(lang, "admin"), "ds:adm")])
        return kb(*rows)

    def show_menu(self, conn, settings, token, chat_id, lang,
                  user_id, message_id=None, intro=""):
        text = intro or esc(welcome_text(settings, lang))
        self.present(token, chat_id, text,
                     self.menu_markup(conn, settings, lang, user_id),
                     message_id)

    def show_offers(self, conn, settings, token, chat_id, lang,
                    kind, message_id=None, renew_user_id="",
                    renew_reseller_id="", user_id=None):
        offers = list_offers(conn, self.scope, kind,
                             enabled_only=True)
        if not offers:
            text = ("فعلاً پلنی برای فروش فعال نیست."
                    if lang == "fa" else
                    "No plan is currently on sale.")
            self.present(token, chat_id, esc(text),
                         kb([btn(tr(lang, "menu"), "ds:menu")]),
                         message_id)
            return
        title = ("پلن را انتخاب کنید:" if lang == "fa"
                 else "Choose a plan:")
        if (renew_user_id or renew_reseller_id) and user_id is not None:
            # Renew target lives in the session: offer+target ids in
            # callback_data would exceed Telegram's 64-byte limit.
            self.set_session(conn, user_id, "choosing_renew_offer", {
                "renew_user_id": renew_user_id,
                "renew_reseller_id": renew_reseller_id})
            conn.commit()
        rows = []
        for offer in offers[:20]:
            rows.append([btn(offer_summary(offer, lang),
                             "ds:offer:%s" % offer["id"])])
        rows.append([btn(tr(lang, "back"), "ds:menu")])
        self.present(token, chat_id, esc(title), kb(*rows),
                     message_id)

    def show_payment(self, conn, settings, token, chat_id, lang,
                     offer, renew_user_id="", renew_reseller_id="",
                     message_id=None, user_id=None):
        if not valid_card(settings.get("card_number")):
            text = ("پرداخت فعلاً فعال نیست؛ با پشتیبانی در تماس "
                    "باشید." if lang == "fa" else
                    "Payment is not configured yet; contact support.")
            self.present(token, chat_id, esc(text),
                         kb([btn(tr(lang, "menu"), "ds:menu")]),
                         message_id)
            return
        self.set_session(conn, user_id if user_id is not None else chat_id, "awaiting_receipt", {
            "offer_id": offer["id"],
            "renew_user_id": renew_user_id,
            "renew_reseller_id": renew_reseller_id})
        if lang == "fa":
            text = (
                "🧾 <b>%s</b>\nمبلغ: <b>%s</b>\n\n"
                "مبلغ را کارت‌به‌کارت به کارت زیر واریز کنید و "
                "رسید (عکس یا متن) را همین‌جا بفرستید. بعد از "
                "تأیید مدیر، اشتراک خودکار تحویل می‌شود.\n\n"
                "شماره کارت:\n<code>%s</code>\nبه نام: %s"
                % (esc(offer_summary(offer, lang)),
                   esc(fmt_price(offer["price"], lang)),
                   esc(grouped_card(settings["card_number"])),
                   esc(settings.get("card_holder") or "—")))
        else:
            text = (
                "🧾 <b>%s</b>\nAmount: <b>%s</b>\n\n"
                "Transfer card-to-card to the card below and send "
                "the receipt (photo or text) here. After admin "
                "approval delivery is automatic.\n\n"
                "Card:\n<code>%s</code>\nHolder: %s"
                % (esc(offer_summary(offer, lang)),
                   esc(fmt_price(offer["price"], lang)),
                   esc(grouped_card(settings["card_number"])),
                   esc(settings.get("card_holder") or "—")))
        self.present(token, chat_id, text,
                     kb([btn(tr(lang, "cancel"), "ds:cancel")]),
                     message_id)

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
                     user_id, message_id=None):
        subs = self.my_subs(conn, user_id)
        reseller = None
        if self.scope == MAIN:
            reseller = conn.execute(
                "SELECT * FROM resellers WHERE telegram_user_id=? "
                "AND telegram_user_id<>'' ORDER BY created_at "
                "LIMIT 1", (str(user_id),)).fetchone()
        if not subs and reseller is None:
            text = ("اشتراکی ندارید." if lang == "fa"
                    else "You have no subscription yet.")
            self.present(token, chat_id, esc(text),
                         kb([btn(tr(lang, "buy_dns"),
                                 "ds:offers:dns")],
                            [btn(tr(lang, "menu"), "ds:menu")]),
                         message_id)
            return
        now = self.app.now()
        lines = []
        rows = []
        for user in subs:
            status = master.user_status_key(user, now)
            label = {"active": "✅", "disabled": "⛔",
                     "expired": "⌛"}.get(status, "•")
            lines.append(
                "%s <code>%s</code> · %s · %s: %s" % (
                    label, esc(user["username"]),
                    esc(master.plan_label(user["plan"], lang)),
                    "انقضا" if lang == "fa" else "expires",
                    esc(master.fmt_ts(user["expires_at"]))
                    if user["expires_at"] else "—"))
            rows.append([btn(
                "%s %s" % (tr(lang, "renew"), user["username"]),
                "ds:renew:u:" + user["id"])])
        if reseller is not None:
            lines.append(
                "👑 <code>%s</code> · %s: %s" % (
                    esc(reseller["username"]),
                    "انقضا" if lang == "fa" else "expires",
                    esc(master.fmt_ts(reseller["expires_at"]))
                    if reseller["expires_at"] else "—"))
            rows.append([btn(tr(lang, "renew") + " 👑",
                             "ds:renew:r:" + reseller["id"])])
        rows.append([btn(tr(lang, "menu"), "ds:menu")])
        self.present(token, chat_id, "\n".join(lines), kb(*rows),
                     message_id)

    def show_orders(self, conn, settings, token, chat_id, lang,
                    user_id, message_id=None):
        rows_data = conn.execute(
            "SELECT * FROM sales_orders WHERE owner=? AND "
            "telegram_user_id=? ORDER BY created_at DESC LIMIT 10",
            (self.scope, str(user_id))).fetchall()
        if not rows_data:
            text = ("سفارشی ندارید." if lang == "fa"
                    else "No orders yet.")
            self.present(token, chat_id, esc(text),
                         kb([btn(tr(lang, "menu"), "ds:menu")]),
                         message_id)
            return
        lines, rows = [], []
        for order in rows_data:
            status = master.order_status_label(order["status"], lang)
            lines.append("🧾 <code>%s</code> · %s · %s · %s" % (
                esc(order_code(order["id"])),
                esc(order["offer_title"] or order["kind"]),
                esc(fmt_price(order["price"], lang)), esc(status)))
            if order["status"] == "rejected":
                reason = REJECT_REASONS.get(
                    order["reject_reason"], REJECT_REASONS["other"])
                lines.append("   ❌ %s" % esc(
                    reason[0] if lang == "fa" else reason[1]))
                rows.append([btn(
                    "%s %s" % (tr(lang, "resend_receipt"),
                               order_code(order["id"])),
                    "ds:resend:" + order["id"])])
        rows.append([btn(tr(lang, "menu"), "ds:menu")])
        self.present(token, chat_id, "\n".join(lines), kb(*rows),
                     message_id)

    # -- admin ---------------------------------------------------------
    def notify_admin_order(self, conn, settings, token, order):
        admin_id = settings.get("admin_id")
        if not admin_id:
            return
        lang = "fa"
        text = (
            "🧾 سفارش جدید <code>%s</code>\n%s\nمبلغ: %s\n"
            "خریدار: %s (<code>%s</code>)%s" % (
                esc(order_code(order["id"])),
                esc(order["offer_title"] or order["kind"]),
                esc(fmt_price(order["price"], lang)),
                esc("@" + order["telegram_username"]
                    if order["telegram_username"] else "—"),
                esc(order["telegram_user_id"]),
                ("\nتمدید است." if order["renew_user_id"] or
                 order["renew_reseller_id"] else "")))
        markup = kb(
            [btn(tr(lang, "approve"), "ds:adm:ok:" + order["id"]),
             btn(tr(lang, "reject"), "ds:adm:no:" + order["id"])])
        try:
            if order["receipt_file_id"] and \
                    order["receipt_kind"] in ("photo", "document"):
                method = "sendPhoto" if \
                    order["receipt_kind"] == "photo" else \
                    "sendDocument"
                field = "photo" if method == "sendPhoto" \
                    else "document"
                self.api(token, method, {
                    "chat_id": admin_id, field:
                    order["receipt_file_id"], "caption": text[:1000],
                    "parse_mode": "HTML", "reply_markup": markup})
            else:
                body = text
                if order["receipt_text"]:
                    body += "\n\nرسید:\n%s" % esc(
                        order["receipt_text"][:1500])
                self.send(token, admin_id, body, markup)
        except RuntimeError:
            pass

    def show_admin(self, conn, settings, token, chat_id, lang,
                   message_id=None):
        stats = owner_stats(conn, self.scope)
        text = ("🛠 مدیریت فروش\nسفارش در انتظار: %d\n"
                "سفارش تأییدشده: %d\nدرآمد: %s"
                % (stats["pending"], stats["approved"],
                   fmt_price(stats["revenue"], lang)))
        markup = kb(
            [btn(tr(lang, "pending_orders"), "ds:adm:pending")],
            [btn(tr(lang, "menu"), "ds:menu")])
        self.present(token, chat_id, esc(text), markup, message_id)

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
                         kb([btn(tr(lang, "back"), "ds:adm")]),
                         message_id)
            return
        lines, rows = [], []
        for order in rows_data:
            lines.append("🧾 <code>%s</code> · %s · %s" % (
                esc(order_code(order["id"])),
                esc(order["offer_title"] or order["kind"]),
                esc(fmt_price(order["price"], lang))))
            rows.append([
                btn("✅ " + order_code(order["id"]),
                    "ds:adm:ok:" + order["id"]),
                btn("❌ " + order_code(order["id"]),
                    "ds:adm:no:" + order["id"])])
        rows.append([btn(tr(lang, "back"), "ds:adm")])
        self.present(token, chat_id, "\n".join(lines), kb(*rows),
                     message_id)

    def admin_decide(self, conn, settings, token, chat_id, lang,
                     user_id, order_id, approve, message_id=None):
        order = get_order(conn, order_id)
        if order is None or order["owner"] != self.scope:
            self.present(token, chat_id, esc("سفارش پیدا نشد."),
                         kb([btn(tr(lang, "back"), "ds:adm")]),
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
            order, delivery = approve_order(
                self.app, conn, order_id,
                "telegram:%s" % user_id, lang=buyer_lang)
        except ProvisionError as exc:
            conn.rollback()
            self.present(
                token, chat_id,
                esc("تأیید انجام نشد: %s\nسفارش همچنان در انتظار "
                    "است؛ مشکل (نود/سقف/پلن) را رفع و دوباره تأیید "
                    "کنید." % exc),
                kb([btn(tr(lang, "back"), "ds:adm:pending")]),
                message_id)
            return
        conn.commit()
        delivered = False
        try:
            self.send(token, order["telegram_user_id"],
                      "🧾 <code>%s</code>\n\n%s" % (
                          esc(order_code(order["id"])), delivery),
                      kb([btn(tr(buyer_lang, "menu"), "ds:menu")]))
            delivered = True
        except RuntimeError as exc:
            conn.execute(
                "UPDATE sales_orders SET delivery_error=? WHERE id=?",
                (str(exc)[:300], order_id))
            conn.commit()
        if delivered:
            conn.execute(
                "UPDATE sales_orders SET delivered_at=?,"
                "delivery_error='' WHERE id=?",
                (self.app.now(), order_id))
            conn.commit()
        self.present(
            token, chat_id,
            esc("✅ سفارش %s تأیید و تحویل شد.%s" % (
                order_code(order_id),
                "" if delivered else
                " (ارسال به خریدار ناموفق بود؛ از پنل دوباره "
                "تحویل دهید.)")),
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
        try:
            self.send(token, order["telegram_user_id"], text,
                      kb([btn(tr(buyer_lang, "resend_receipt"),
                              "ds:resend:" + order_id)]))
        except RuntimeError:
            pass
        self.present(token, chat_id,
                     esc("رسید رد و به خریدار اعلام شد."),
                     kb([btn(tr(lang, "pending_orders"),
                             "ds:adm:pending")]), message_id)

    # -- trial -----------------------------------------------------------
    def claim_trial(self, conn, settings, token, chat_id, lang,
                    user):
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
                         kb([btn(tr(lang, "buy_dns"),
                                 "ds:offers:dns")],
                            [btn(tr(lang, "menu"), "ds:menu")]))
            return
        try:
            sub = provision_dns(
                self.app, conn, self.scope, None, user_id,
                user.get("username", ""), trial_days=days)
        except ProvisionError as exc:
            conn.rollback()
            self.present(token, chat_id,
                         esc("تست فعلاً ممکن نیست: %s" % exc),
                         kb([btn(tr(lang, "menu"), "ds:menu")]))
            return
        conn.execute(
            "INSERT INTO dns_trial_claims(scope,telegram_user_id,"
            "user_id,created_at) VALUES(?,?,?,?)",
            (self.scope, user_id, sub["id"], self.app.now()))
        text = dns_delivery_text(self.app, conn, sub, self.scope,
                                 lang)
        conn.commit()
        self.send(token, chat_id, text,
                  kb([btn(tr(lang, "menu"), "ds:menu")]))

    # -- update handling -------------------------------------------------
    def process_update(self, update):
        conn = self.app.db()
        try:
            settings = settings_for(self.app, conn, self.scope)
            if not settings or not settings["enabled"] or \
                    not settings["token"]:
                return False
            token = settings["token"]
            if isinstance(update.get("callback_query"), dict):
                return self.handle_callback(
                    conn, settings, token, update["callback_query"])
            if isinstance(update.get("message"), dict):
                return self.handle_message(
                    conn, settings, token, update["message"])
            return False
        finally:
            conn.close()

    def _gate(self, conn, settings, token, chat_id, user):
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
        chat_id, user_id = chat.get("id"), user.get("id")
        if chat_id is None or user_id is None:
            return False
        if chat.get("type") not in (None, "private"):
            return False
        text = (message.get("text") or "").strip()
        lang = self.lang_of(conn, user_id, user.get("username", ""))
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
                and not self.is_admin(settings, user_id):
            self.blocked_reply(token, chat_id, lang)
            conn.commit()
            return True
        if text.startswith("/start"):
            self.clear_session(conn, user_id)
            if not self._gate(conn, settings, token, chat_id, user):
                return True
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id)
            conn.commit()
            return True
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
        self.show_menu(conn, settings, token, chat_id, lang, user_id)
        conn.commit()
        return True

    def _receipt_message(self, conn, settings, token, chat_id, lang,
                         user, message, state, data):
        user_id = user.get("id")
        file_id, kind = "", ""
        photos = message.get("photo")
        if isinstance(photos, list) and photos:
            file_id = photos[-1].get("file_id", "")
            kind = "photo"
        elif isinstance(message.get("document"), dict):
            file_id = message["document"].get("file_id", "")
            kind = "document"
        text = (message.get("text") or message.get("caption")
                or "").strip()
        if not file_id and len(text) < 4:
            self.send(token, chat_id, esc(
                "رسید را به‌صورت عکس یا متن بفرستید."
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
        else:
            offer = get_offer(conn, data.get("offer_id", ""))
            if offer is None or offer["owner"] != self.scope or \
                    not offer["enabled"]:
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
            if dup is not None:
                # A corrected receipt replaces the pending one.
                conn.execute(
                    "UPDATE sales_orders SET receipt_file_id=?,"
                    "receipt_kind=?,receipt_text=?,updated_at=? "
                    "WHERE id=?",
                    (file_id, kind, text[:2000],
                     int(time.time()), dup["id"]))
                order = get_order(conn, dup["id"])
            else:
                order = create_order(
                    conn, self.scope, offer, user_id,
                    user.get("username", ""), file_id, kind, text,
                    renew_user_id=data.get("renew_user_id", ""),
                    renew_reseller_id=data.get(
                        "renew_reseller_id", ""))
        self.clear_session(conn, user_id)
        conn.commit()
        self.send(token, chat_id, esc(
            "🧾 رسید سفارش %s ثبت شد و در انتظار تأیید مدیر است. "
            "نتیجه همین‌جا اعلام می‌شود." % order_code(order["id"])
            if lang == "fa" else
            "🧾 Receipt for order %s received; awaiting admin "
            "approval. The result will be announced here."
            % order_code(order["id"])),
            kb([btn(tr(lang, "orders"), "ds:orders")],
               [btn(tr(lang, "menu"), "ds:menu")]))
        self.notify_admin_order(conn, settings, token, order)
        return True

    def handle_callback(self, conn, settings, token, callback):
        user = callback.get("from") or {}
        message = callback.get("message") or {}
        chat = message.get("chat") or {}
        chat_id, user_id = chat.get("id"), user.get("id")
        data = callback.get("data") or ""
        message_id = message.get("message_id")
        if chat_id is None or user_id is None:
            return False
        if chat.get("type") not in (None, "private"):
            return False
        self.answer(token, callback.get("id", ""))
        lang = self.lang_of(conn, user_id, user.get("username", ""))
        if self.is_blocked(conn, user_id, user.get("username", "")) \
                and not self.is_admin(settings, user_id):
            self.blocked_reply(token, chat_id, lang)
            conn.commit()
            return True
        if data.startswith("ds:lang:"):
            lang = data.rsplit(":", 1)[-1]
            if lang not in ("fa", "en"):
                lang = "fa"
            self.set_lang(conn, user_id, lang)
            conn.commit()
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
                self.is_admin(settings, user_id)):
            if not self._gate(conn, settings, token, chat_id, user):
                return True
        parts = data.split(":")
        # ds:<action>[:args...]
        action = parts[1] if len(parts) > 1 else ""
        if action == "menu" or data == "ds:cancel":
            self.clear_session(conn, user_id)
            conn.commit()
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
        elif action == "offers" and len(parts) > 2:
            kind = parts[2] if parts[2] in ("dns", "reseller") \
                else "dns"
            if kind == "reseller" and self.scope != MAIN:
                kind = "dns"
            self.show_offers(conn, settings, token, chat_id, lang,
                             kind, message_id)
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
            if offer is None or offer["owner"] != self.scope or \
                    not offer["enabled"]:
                self.present(token, chat_id, esc(
                    "این پلن دیگر فعال نیست." if lang == "fa" else
                    "This plan is no longer available."),
                    kb([btn(tr(lang, "menu"), "ds:menu")]),
                    message_id)
            else:
                self.show_payment(conn, settings, token, chat_id,
                                  lang, offer, renew_user,
                                  renew_reseller, message_id, user_id=user_id)
                conn.commit()
        elif action == "trial":
            self.claim_trial(conn, settings, token, chat_id, lang,
                             user)
        elif action == "mysubs":
            self.show_my_subs(conn, settings, token, chat_id, lang,
                              user_id, message_id)
        elif action == "renew":
            if len(parts) > 3 and parts[2] == "u":
                self.show_offers(conn, settings, token, chat_id,
                                 lang, "dns", message_id,
                                 renew_user_id=parts[3], user_id=user_id)
            elif len(parts) > 3 and parts[2] == "r" and \
                    self.scope == MAIN:
                self.show_offers(conn, settings, token, chat_id,
                                 lang, "reseller", message_id,
                                 renew_reseller_id=parts[3], user_id=user_id)
            else:
                self.show_my_subs(conn, settings, token, chat_id,
                                  lang, user_id, message_id)
        elif action == "orders":
            self.show_orders(conn, settings, token, chat_id, lang,
                             user_id, message_id)
        elif action == "resend" and len(parts) > 2:
            order = get_order(conn, parts[2])
            if order is None or order["owner"] != self.scope or \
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
                self.present(token, chat_id, esc(
                    "رسید جدید سفارش %s را بفرستید."
                    % order_code(order["id"]) if lang == "fa" else
                    "Send the new receipt for order %s."
                    % order_code(order["id"])),
                    kb([btn(tr(lang, "cancel"), "ds:cancel")]),
                    message_id)
        elif action == "faq":
            self.present(token, chat_id,
                         esc(faq_text(settings, lang)[:3500]),
                         kb([btn(tr(lang, "menu"), "ds:menu")]),
                         message_id)
        elif action == "support":
            support = (settings.get("support") or "").strip()
            text = ("پشتیبانی: %s" % support if support else
                    "پشتیبانی از همین ربات انجام می‌شود؛ سفارش و "
                    "رسید را همین‌جا پیگیری کنید.") \
                if lang == "fa" else \
                ("Support: %s" % support if support else
                 "Support is handled in this bot; track your order "
                 "here.")
            self.present(token, chat_id, esc(text),
                         kb([btn(tr(lang, "menu"), "ds:menu")]),
                         message_id)
        elif action == "rules":
            self.present(token, chat_id,
                         esc(rules_text(settings, lang)[:3500]),
                         kb([btn(tr(lang, "menu"), "ds:menu")]),
                         message_id)
        elif action == "adm":
            if not self.is_admin(settings, user_id):
                self.present(token, chat_id, esc(
                    "دسترسی مدیریت ندارید." if lang == "fa" else
                    "No admin access."),
                    kb([btn(tr(lang, "menu"), "ds:menu")]),
                    message_id)
                return True
            sub = parts[2] if len(parts) > 2 else ""
            if sub == "pending":
                self.show_admin_pending(conn, settings, token,
                                        chat_id, lang, message_id)
            elif sub == "ok" and len(parts) > 3:
                self.admin_decide(conn, settings, token, chat_id,
                                  lang, user_id, parts[3], True,
                                  message_id)
            elif sub == "no" and len(parts) > 3:
                self.admin_decide(conn, settings, token, chat_id,
                                  lang, user_id, parts[3], False,
                                  message_id)
            elif sub == "rej" and len(parts) > 4:
                self.admin_reject(conn, settings, token, chat_id,
                                  lang, user_id, parts[3], parts[4],
                                  message_id)
            else:
                self.show_admin(conn, settings, token, chat_id, lang,
                                message_id)
        else:
            self.show_menu(conn, settings, token, chat_id, lang,
                           user_id, message_id)
        conn.commit()
        return True


# ---------------------------------------------------------------------------
# webhook registration (automatic, no cron)
# ---------------------------------------------------------------------------

def reseller_webhook_url(app, reseller_id):
    base = (app.cfg.get("central_url") or
            master.CENTRAL_URL).rstrip("/")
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
            "bot_webhook_secret_hash_prev='' WHERE id=?",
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
        conn.execute(
            "UPDATE resellers SET bot_webhook_secret_hash_prev="
            "bot_webhook_secret_hash,bot_webhook_secret_hash=?,"
            "bot_username=CASE WHEN ?<>'' THEN '@'||? ELSE "
            "bot_username END WHERE id=?",
            (hashlib.sha256(secret.encode()).hexdigest(), username,
             username, reseller["id"]))
        info = master.telegram_api_call(token, "getWebhookInfo", {},
                                        timeout=8,
                                        transport=transport)
        if not isinstance(info, dict) or info.get("url") != url:
            raise RuntimeError(
                "Telegram webhook URL could not be verified.")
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
        done += 1
    return done


# ---------------------------------------------------------------------------
# expiry reminders (opportunistic, deduped; no cron)
# ---------------------------------------------------------------------------

def process_sales_reminders(app, conn, transport=None):
    """Remind DNS buyers / reseller buyers 3 and 1 days before
    expiry through the bot they bought from. Caller commits."""
    now = app.now()
    sent = 0
    transport = transport if transport is not None else \
        app.telegram_transport()
    subjects = []
    for user in conn.execute(
            "SELECT * FROM node_users WHERE telegram_user_id<>'' "
            "AND expires_at IS NOT NULL AND expires_at>? AND "
            "enabled=1", (now,)).fetchall():
        owner = user["reseller_id"] or MAIN
        subjects.append(("dns", user["id"], owner,
                         user["telegram_user_id"],
                         int(user["expires_at"]),
                         user["username"]))
    for reseller in conn.execute(
            "SELECT * FROM resellers WHERE telegram_user_id<>'' "
            "AND expires_at IS NOT NULL AND expires_at>? AND "
            "enabled=1", (now,)).fetchall():
        subjects.append(("reseller", reseller["id"], MAIN,
                         reseller["telegram_user_id"],
                         int(reseller["expires_at"]),
                         reseller["username"]))
    settings_cache = {}
    for kind, subject_id, owner, telegram_id, expires, name in \
            subjects:
        days_left = (expires - now) / 86400.0
        for days_before in (3, 1):
            if not (days_before - 1 < days_left <= days_before):
                continue
            seen = conn.execute(
                "SELECT 1 FROM sales_reminders WHERE "
                "subject_type=? AND subject_id=? AND days_before=? "
                "AND expires_at=?",
                (kind, subject_id, days_before, expires)).fetchone()
            if seen:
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
            text = ("⏰ اشتراک «%s» تا %s منقضی می‌شود. برای تمدید "
                    "از دکمهٔ تمدید استفاده کنید."
                    % (name, master.fmt_ts(expires))
                    if lang == "fa" else
                    "⏰ Subscription “%s” expires on %s. Use Renew "
                    "to extend it." % (name,
                                       master.fmt_ts(expires)))
            try:
                bot.send(settings["token"], telegram_id, esc(text),
                         kb([btn(tr(lang, "renew"), "ds:renew")]))
            except RuntimeError:
                continue
            conn.execute(
                "INSERT OR IGNORE INTO sales_reminders(subject_type,"
                "subject_id,owner,telegram_user_id,days_before,"
                "expires_at,sent_at) VALUES(?,?,?,?,?,?,?)",
                (kind, subject_id, owner, str(telegram_id),
                 days_before, expires, now))
            sent += 1
    return sent


# ---------------------------------------------------------------------------
# panel pages (admin /admin/sales, reseller /reseller/sales)
# ---------------------------------------------------------------------------

def _stat(label, value):
    return ('<div class="stat"><div class="label">%s</div>'
            '<div class="value">%s</div></div>' % (esc(label), value))


def _offer_fields(lang, offer=None, kind="dns", allowed_plans=None):
    en = lang == "en"
    v = dict(offer) if offer else {}
    def val(key, default=""):
        return esc(v.get(key, default))
    cap_gb = int(v.get("traffic_cap_bytes") or 0) // GB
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
    return (
        '<input type="hidden" name="kind" value="%s">'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="text" name="title_fa" maxlength="80" '
        'value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="text" name="title_en" maxlength="80" '
        'dir="ltr" value="%s"></div></div>'
        '<div class="grid2"><div><label>%s</label>'
        '<select name="plan">%s</select></div>'
        '<div><label>%s</label>'
        '<input type="number" name="price" min="1" dir="ltr" '
        'value="%s" required></div></div>'
        '%s'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="number" name="duration_months" min="0" '
        'max="120" dir="ltr" value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="number" name="duration_days" min="0" '
        'max="3650" dir="ltr" value="%s"></div></div>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="number" name="traffic_cap_gb" min="0" '
        'dir="ltr" value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="number" name="max_users" min="0" dir="ltr" '
        'value="%s"></div></div>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="number" name="max_clients" min="1" '
        'max="1000000" step="1" required dir="ltr" '
        'value="%s"></div></div>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="number" name="sort" min="0" dir="ltr" '
        'value="%s"></div>'
        '<div><label class="check"><input type="checkbox" '
        'name="enabled" value="1"%s><span>%s</span></label></div>'
        '</div>'
        % (kind,
           "Title (FA)" if en else "عنوان فارسی", val("title_fa"),
           "Title (EN)" if en else "عنوان انگلیسی", val("title_en"),
           "Plan" if en else "پلن", plan_opts,
           "Price (Toman)" if en else "قیمت (تومان)",
           val("price", ""), allowed_checks,
           "Duration (months)" if en else "مدت (ماه)",
           val("duration_months", 1),
           "Duration (days)" if en else "مدت (روز)",
           val("duration_days", 0),
           "Traffic cap GB (0=unlimited)" if en else
           "سقف حجم گیگ (۰=نامحدود)", cap_gb,
           "Max users (reseller plans)" if en else
           "سقف کاربر (پلن نمایندگی)", val("max_users", 0),
           "Number of clients (number of IPs that can be registered)" if en else
           "تعداد کلاینت (تعداد IP های قابل ثبت)",
           val("max_clients", 1) if int(v.get("max_clients") or 0) >= 1 else 1,
           "Sort" if en else "ترتیب", val("sort", 0),
           " checked" if v.get("enabled", 1) else "",
           "Enabled" if en else "فعال"))


def _offers_html(conn, lang, owner, base, csrf):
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
                   esc(offer_summary(offer, lang)),
                   "Price" if en else "قیمت",
                   esc(fmt_price(offer["price"], lang)),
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
                   _offer_fields(lang, offer, kind, allowed_plans=allowed_plans),
                   "Cancel" if en else "لغو",
                   "Save" if en else "ذخیره"),
                lang=lang))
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
               _offer_fields(lang, None, kind, allowed_plans=allowed_plans),
               "Cancel" if en else "لغو",
               "Add" if en else "افزودن"),
            lang=lang)
        blocks.append(
            '<div class="card"><div class="page-head"><h2>%s</h2>'
            '<button class="btn" type="button" '
            'data-open="add-offer-%s">+ %s</button></div>%s</div>%s%s'
            % (esc(title), kind, "Add" if en else "افزودن", table,
               add_modal, "".join(modals)))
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
        if order["status"] == "pending":
            actions.append(master.menu_action(
                csrf, "%s/orders/%s/approve" % (base, oid),
                "Approve & deliver" if en else "تأیید و تحویل"))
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
        rows.append(
            '<tr><td data-label="%s"><b class="mono">%s</b>'
            '<span class="sub">%s</span></td>'
            '<td data-label="%s">%s<span class="sub">%s</span></td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s">%s</td>'
            '<td data-label="%s"><span class="badge %s">%s</span>'
            '%s</td>'
            '<td class="actions-cell">%s</td></tr>'
            % ("Order" if en else "سفارش",
               esc(order_code(order["id"])),
               esc(master.fmt_ts(order["created_at"])),
               "Buyer" if en else "خریدار",
               esc("@" + order["telegram_username"]
                   if order["telegram_username"] else "—"),
               esc(order["telegram_user_id"]),
               "Plan" if en else "پلن",
               esc(order["offer_title"] or order["kind"]),
               "Price" if en else "قیمت",
               esc(fmt_price(order["price"], lang)),
               "Status" if en else "وضعیت", badge,
               esc(master.order_status_label(order["status"], lang)),
               ('<span class="sub">%s: %s</span>' % (
                   "receipt" if en else "رسید", esc(receipt))),
               master.dots_menu(actions) if actions else ""))
    table = ('<div class="table-wrap"><table class="responsive">'
             '<thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th>'
             '<th>%s</th><th></th></tr></thead><tbody>%s</tbody>'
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
        '%s</div>'
        % ("Orders" if en else "سفارش‌ها", base,
           master.icon("search"), esc(req.query.get("q") or ""),
           "Search code/buyer…" if en else "جست‌وجوی کد/خریدار…",
           status_opts, "Search" if en else "جست‌وجو", table))


def _deliver_from_panel(app, conn, owner, order, delivery):
    settings = settings_for(app, conn, owner)
    if not settings or not settings["token"] or not delivery:
        return False
    bot = DnsSalesBot(app, owner,
                      transport=app.telegram_transport())
    lang = bot.lang_of(conn, order["telegram_user_id"])
    try:
        bot.send(settings["token"], order["telegram_user_id"],
                 "🧾 <code>%s</code>\n\n%s" % (
                     esc(order_code(order["id"])), delivery),
                 kb([btn(tr(lang, "menu"), "ds:menu")]))
    except RuntimeError as exc:
        conn.execute(
            "UPDATE sales_orders SET delivery_error=? WHERE id=?",
            (master._sanitize_bot_error(exc, settings["token"]),
             order["id"]))
        return False
    conn.execute(
        "UPDATE sales_orders SET delivered_at=?,delivery_error='' "
        "WHERE id=?", (app.now(), order["id"]))
    return True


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
            return _sales_error(req, owner, base,
                                "Plan price/duration is invalid."
                                if en else
                                "قیمت یا مدت پلن نامعتبر است.")
        save_offer(conn, values, now=app.now())
        conn.commit()
        return master.redirect(req, base + "?msg=sales_saved")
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
            return _sales_error(req, owner, base,
                                "Plan price/duration is invalid."
                                if en else
                                "قیمت یا مدت پلن نامعتبر است.")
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
    conn.commit()
    return master.redirect(req, base + "?msg=sales_saved")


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
        bot = DnsSalesBot(app, owner)
        buyer_lang = bot.lang_of(conn, order["telegram_user_id"])
        try:
            order, delivery = approve_order(
                app, conn, order_id, "panel", lang=buyer_lang)
        except ProvisionError as exc:
            conn.rollback()
            return _sales_error(
                req, owner, base,
                ("Approval failed: %s. The order stays pending."
                 % exc) if en else
                ("تأیید انجام نشد: %s. سفارش همچنان در انتظار "
                 "است." % exc))
        conn.commit()
        _deliver_from_panel(app, conn, owner, order, delivery)
        conn.commit()
        return master.redirect(req, base + "?msg=sales_approved")
    if action == "redeliver":
        bot = DnsSalesBot(app, owner)
        buyer_lang = bot.lang_of(conn, order["telegram_user_id"])
        delivery = _redelivery_text(app, conn, order, buyer_lang)
        _deliver_from_panel(app, conn, owner, order, delivery)
        conn.commit()
        return master.redirect(req, base + "?msg=sales_saved")
    if action == "reject":
        reason = req.form.get("reason") or "other"
        if reject_order(conn, order_id, "panel", reason):
            conn.commit()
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
                                "ds:resend:" + order_id)]))
                except RuntimeError:
                    pass
        if order["status"] != "pending":
            return _sales_error(
                req, owner, base,
                "Order already decided." if en else
                "این سفارش قبلاً تعیین‌تکلیف شده است.")
        return master.redirect(req, base + "?msg=sales_rejected")
    return _sales_error(req, owner, base, "Invalid action.",
                        status=404)


def _sales_error(req, owner, base, message, status=400):
    # Rendered by the owning page handler via a flash query param;
    # kept simple and safe (no reflected HTML).
    import urllib.parse as _up
    return master.redirect(
        req, base + "?err=sales_error&err_text=" +
        _up.quote(str(message)[:300]))


def _sales_flash(req, lang):
    en = lang == "en"
    msg = req.query.get("msg", "")
    texts = {
        "sales_saved": ("Saved." if en else "ذخیره شد."),
        "sales_approved": ("Order approved and delivered."
                           if en else "سفارش تأیید و تحویل شد."),
        "sales_rejected": ("Receipt rejected." if en
                           else "رسید رد شد."),
    }
    out = ""
    if msg in texts:
        out += master.alert_html("ok", texts[msg])
    if req.query.get("err"):
        detail = (req.query.get("err_text") or "")[:300]
        out += master.alert_html(
            "err", detail or ("Operation failed; check the values "
            "and try again." if en else
            "عملیات انجام نشد؛ مقادیر را بررسی و دوباره تلاش کنید."))
    return out


def handle_admin_sales(app, req, conn):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    csrf = req.csrf_token()
    if req.method == "POST":
        form = req.form
        card = re.sub(r"\D", "", form.get("card_number") or "")
        if card and not valid_card(card):
            return master.redirect(req, "/admin/sales?err=card")
        plan = master.normalize_plan(
            form.get("trial_plan") or "gaming") or "gaming"
        values = {
            "dns_sales_enabled": "1" if form.get("enabled") else "0",
            "dns_sales_card_number": card,
            "dns_sales_card_holder":
                (form.get("card_holder") or "").strip()[:80],
            "dns_sales_support":
                (form.get("support") or "").strip()[:120],
            "dns_sales_welcome":
                (form.get("welcome") or "").strip()[:2000],
            "dns_sales_rules":
                (form.get("rules") or "").strip()[:8000],
            "dns_sales_faq": (form.get("faq") or "").strip()[:8000],
            "dns_sales_trial_days": str(max(0, min(30, int(
                re.sub(r"\D", "", form.get("trial_days") or "")
                or 0)))),
            "dns_sales_trial_plan": plan,
            "dns_sales_default_node_id":
                (form.get("default_node_id") or "").strip()
                if conn.execute(
                    "SELECT 1 FROM nodes n JOIN gateways g "
                    "ON g.id=n.gateway_id WHERE n.id=? "
                    "AND g.owner_reseller_id=''",
                    ((form.get("default_node_id") or "").strip(),)
                ).fetchone() else "",
        }
        for key, value in values.items():
            master.set_setting(conn, key, value)
        conn.commit()
        return master.redirect(req, "/admin/sales?msg=sales_saved")
    settings = main_settings(app, conn)
    stats = owner_stats(conn, MAIN)
    nodes = conn.execute(
        "SELECT n.id,n.name,g.name AS gateway_name FROM nodes n "
        "JOIN gateways g ON g.id=n.gateway_id "
        "WHERE g.owner_reseller_id='' ORDER BY n.created_at"
    ).fetchall()
    node_opts = '<option value="">%s</option>' % (
        "Least loaded (automatic)" if en else
        "کم‌بارترین (خودکار)") + "".join(
        '<option value="%s"%s>%s · %s</option>' % (
            esc(n["id"]),
            " selected" if settings["default_node_id"] == n["id"]
            else "", esc(n["name"]), esc(n["gateway_name"]))
        for n in nodes)
    plan_opts = "".join(
        '<option value="%s"%s>%s</option>' % (
            p, " selected" if settings["trial_plan"] == p else "",
            esc(master.plan_label(p, lang))) for p in master.PLANS)
    body = (
        _sales_flash(req, lang)
        + '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div></div>'
        % ("DNS & reseller sales" if en else
           "فروش DNS و نمایندگی",
           "The main bot sells DNS subscriptions and reseller "
           "accounts; card-to-card, manual approval, automatic "
           "delivery." if en else
           "ربات اصلی اشتراک DNS و حساب نمایندگی می‌فروشد؛ "
           "کارت‌به‌کارت، تأیید دستی، تحویل خودکار.")
        + '<div class="stats">%s%s%s%s</div>' % (
            _stat("Pending" if en else "در انتظار", stats["pending"]),
            _stat("Approved" if en else "تأییدشده",
                  stats["approved"]),
            _stat("Revenue" if en else "درآمد",
                  esc(fmt_price(stats["revenue"], lang))),
            _stat("Bot" if en else "ربات",
                  esc(settings["bot_username"] or "—")))
        + '<div class="card"><h2>%s</h2>'
        '<form method="post" action="/admin/sales">%s'
        '<label class="check"><input type="checkbox" name="enabled" '
        'value="1"%s><span>%s</span></label>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="text" name="card_number" dir="ltr" '
        'inputmode="numeric" value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="text" name="card_holder" value="%s"></div>'
        '</div>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="text" name="support" dir="ltr" value="%s">'
        '</div>'
        '<div><label>%s</label><select name="default_node_id">%s'
        '</select></div></div>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="number" name="trial_days" min="0" max="30" '
        'dir="ltr" value="%s"></div>'
        '<div><label>%s</label><select name="trial_plan">%s'
        '</select></div></div>'
        '<label>%s</label><textarea name="welcome" rows="2">%s'
        '</textarea>'
        '<label>%s</label><textarea name="rules" rows="5">%s'
        '</textarea>'
        '<label>%s</label><textarea name="faq" rows="5">%s'
        '</textarea>'
        '<p class="muted small">%s</p>'
        '<div class="form-foot"><button class="btn" type="submit">'
        '%s</button></div></form></div>'
        % ("Main sales bot" if en else "ربات فروش اصلی",
           master.csrf_field(csrf),
           " checked" if settings["enabled"] else "",
           "Enable DNS/reseller sales in the main bot" if en else
           "فروش DNS/نمایندگی در ربات اصلی فعال باشد",
           "Card number (blank = bot card)" if en else
           "شماره کارت (خالی = کارت ربات)",
           esc(grouped_card(settings["card_number"])),
           "Card holder" if en else "نام صاحب کارت",
           esc(settings["card_holder"]),
           "Support" if en else "پشتیبانی",
           esc(settings["support"]),
           "Default node for new DNS users" if en else
           "نود پیش‌فرض کاربران جدید DNS", node_opts,
           "Free trial days (0=off)" if en else
           "روز تست رایگان (۰=خاموش)", settings["trial_days"],
           "Trial plan" if en else "پلن تست", plan_opts,
           "Welcome text" if en else "متن خوش‌آمد",
           esc(settings["welcome"]),
           "Rules" if en else "قوانین", esc(settings["rules"]),
           "FAQ" if en else "سؤالات متداول", esc(settings["faq"]),
           "Bot token/webhook are managed in Settings → Bot; "
           "this section only adds DNS + reseller sales to it."
           if en else
           "توکن و اتصال تلگرام ربات در «تنظیمات ← ربات» مدیریت "
           "می‌شود؛ این بخش فقط فروش DNS و نمایندگی را به همان "
           "ربات اضافه می‌کند.",
           "Save" if en else "ذخیره")
        + _offers_html(conn, lang, MAIN, "/admin/sales", csrf)
        + _orders_html(app, conn, lang, MAIN, "/admin/sales", csrf,
                       req))
    return master.respond(req, 200, master.page(
        req, "DNS sales" if en else "فروش DNS", body,
        authed=True, csrf=csrf))


def handle_reseller_sales(app, req, conn, reseller):
    lang = getattr(req, "lang", "en")
    en = lang == "en"
    csrf = req.csrf_token()
    if req.method == "POST":
        form = req.form
        card = re.sub(r"\D", "", form.get("card_number") or "")
        if card and not valid_card(card):
            return master.redirect(req, "/reseller/sales?err=card")
        bot_username = (form.get("bot_username") or "").strip()
        if bot_username and not re.match(
                r"^@?[A-Za-z0-9_]{3,64}$", bot_username):
            return master.redirect(req, "/reseller/sales?err=user")
        if bot_username and not bot_username.startswith("@"):
            bot_username = "@" + bot_username
        admin_id = re.sub(r"\D", "",
                          form.get("admin_telegram_id") or "")
        plan = master.normalize_plan(form.get("trial_plan") or "gaming")
        if plan not in master.reseller_allowed_plans(reseller):
            return master.redirect(
                req, "/reseller/sales?err=plan_not_allowed")
        old_token = master.decrypt_secret(
            app, reseller["bot_token_enc"]) or "" \
            if reseller["bot_token_enc"] else ""
        new_token = (form.get("bot_token") or "").strip()
        conn.execute(
            "UPDATE resellers SET bot_enabled=?,bot_username=?,"
            "bot_token_enc=?,bot_card_number=?,bot_card_holder=?,"
            "bot_support=?,bot_welcome=?,bot_rules=?,bot_faq=?,"
            "bot_admin_telegram_id=?,bot_trial_days=?,"
            "bot_trial_plan=?,updated_at=? WHERE id=?",
            (1 if form.get("enabled") else 0, bot_username,
             master.encrypt_secret(app, new_token) if new_token
             else reseller["bot_token_enc"],
             card, (form.get("card_holder") or "").strip()[:80],
             (form.get("support") or "").strip()[:120],
             (form.get("welcome") or "").strip()[:2000],
             (form.get("rules") or "").strip()[:8000],
             (form.get("faq") or "").strip()[:8000], admin_id,
             max(0, min(30, int(re.sub(
                 r"\D", "", form.get("trial_days") or "") or 0))),
             plan, app.now(), reseller["id"]))
        conn.commit()
        fresh = master.get_reseller(conn, reseller["id"])
        result = sync_reseller_webhook(
            app, conn, fresh,
            previous_token=old_token if new_token and
            new_token != old_token else "")
        conn.commit()
        msg = "sales_saved" if result["ok"] else "sales_saved"
        return master.redirect(
            req, "/reseller/sales?msg=" + msg +
            ("" if result["ok"] else "&err=webhook"))
    settings = reseller_settings(app, conn, reseller)
    stats = owner_stats(conn, reseller["id"])
    allowed_trial = master.reseller_allowed_plans(reseller)
    trial_selected = settings["trial_plan"] \
        if settings["trial_plan"] in allowed_trial else (
            allowed_trial[0] if allowed_trial else "")
    plan_opts = "".join(
        '<option value="%s"%s>%s</option>' % (
            p, " selected" if trial_selected == p else "",
            esc(master.plan_label(p, lang)))
        for p in allowed_trial) or (
        '<option value="">%s</option>' % (
            "No allowed plan" if en else "پلن مجازی ندارید"))
    webhook_note = ""
    if reseller["bot_webhook_status"]:
        webhook_note = ('<p class="muted small">Webhook: <b>%s</b>%s'
                        '</p>' % (
                            esc(reseller["bot_webhook_status"]),
                            (" · " + esc(
                                reseller["bot_webhook_error"]))
                            if reseller["bot_webhook_error"]
                            else ""))
    body = (
        _sales_flash(req, lang)
        + '<div class="page-head"><div><h1>%s</h1>'
        '<div class="sub">%s</div></div></div>'
        % ("My sales bot" if en else "ربات فروش من",
           "Your own bot sells DNS to your users only; orders and "
           "revenue are yours." if en else
           "ربات شما فقط به کاربران خودتان DNS می‌فروشد؛ سفارش و "
           "درآمد فقط برای شماست.")
        + '<div class="stats">%s%s%s%s</div>' % (
            _stat("Pending" if en else "در انتظار", stats["pending"]),
            _stat("Approved" if en else "تأییدشده",
                  stats["approved"]),
            _stat("Revenue" if en else "درآمد",
                  esc(fmt_price(stats["revenue"], lang))),
            _stat("Bot" if en else "ربات",
                  esc(settings["bot_username"] or "—")))
        + '<div class="card"><h2>%s</h2>%s'
        '<form method="post" action="/reseller/sales">%s'
        '<label class="check"><input type="checkbox" name="enabled" '
        'value="1"%s><span>%s</span></label>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="text" name="bot_username" dir="ltr" '
        'value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="password" name="bot_token" dir="ltr" '
        'autocomplete="off" placeholder="%s"></div></div>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="text" name="card_number" dir="ltr" '
        'inputmode="numeric" value="%s"></div>'
        '<div><label>%s</label>'
        '<input type="text" name="card_holder" value="%s"></div>'
        '</div>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="text" name="support" dir="ltr" value="%s">'
        '</div>'
        '<div><label>%s</label>'
        '<input type="text" name="admin_telegram_id" dir="ltr" '
        'inputmode="numeric" value="%s"></div></div>'
        '<div class="grid2"><div><label>%s</label>'
        '<input type="number" name="trial_days" min="0" max="30" '
        'dir="ltr" value="%s"></div>'
        '<div><label>%s</label><select name="trial_plan">%s'
        '</select></div></div>'
        '<label>%s</label><textarea name="welcome" rows="2">%s'
        '</textarea>'
        '<label>%s</label><textarea name="rules" rows="5">%s'
        '</textarea>'
        '<label>%s</label><textarea name="faq" rows="5">%s'
        '</textarea>'
        '<p class="muted small">%s</p>'
        '<div class="form-foot"><button class="btn" type="submit">'
        '%s</button></div></form></div>'
        % ("Bot settings" if en else "تنظیمات ربات", webhook_note,
           master.csrf_field(csrf),
           " checked" if reseller["bot_enabled"] else "",
           "Bot enabled (webhook registers automatically)" if en
           else "ربات فعال باشد (اتصال تلگرام خودکار ثبت می‌شود)",
           "Bot username" if en else "یوزرنیم ربات",
           esc(settings["bot_username"]),
           "Bot token" if en else "توکن ربات",
           "unchanged" if reseller["bot_token_enc"] else "",
           "Card number" if en else "شماره کارت",
           esc(grouped_card(settings["card_number"])),
           "Card holder" if en else "نام صاحب کارت",
           esc(settings["card_holder"]),
           "Support" if en else "پشتیبانی",
           esc(settings["support"]),
           "Your Telegram numeric ID (order alerts/approval)"
           if en else
           "آیدی عددی تلگرام شما (هشدار/تأیید سفارش)",
           esc(settings["admin_id"]),
           "Free trial days (0=off)" if en else
           "روز تست رایگان (۰=خاموش)", settings["trial_days"],
           "Trial plan" if en else "پلن تست", plan_opts,
           "Welcome text" if en else "متن خوش‌آمد",
           esc(settings["welcome"]),
           "Rules" if en else "قوانین", esc(settings["rules"]),
           "FAQ" if en else "سؤالات متداول", esc(settings["faq"]),
           "Payment is card-to-card with your manual approval; "
           "delivery is automatic. No buyer name/phone is asked."
           if en else
           "پرداخت کارت‌به‌کارت با تأیید دستی شماست و تحویل "
           "خودکار انجام می‌شود. نام/شماره خریدار گرفته نمی‌شود.",
           "Save & connect" if en else "ذخیره و اتصال")
        + _offers_html(conn, lang, reseller["id"],
                       "/reseller/sales", csrf)
        + _orders_html(app, conn, lang, reseller["id"],
                       "/reseller/sales", csrf, req))
    return master.respond(req, 200, master.reseller_page(
        req, reseller, "Sales bot" if en else "ربات فروش", body,
        csrf=csrf))
