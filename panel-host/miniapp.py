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
import threading
import time
import uuid
from urllib.parse import parse_qsl

import app as master
import dns_sales

MAIN = dns_sales.MAIN
SESSION_TTL = 1800
SESSION_ABSOLUTE_TTL = 12 * 3600
INITDATA_MAX_AGE = 3600
# Actions whose result is claimed/replayed by idempotency key.
IDEMPOTENT_ACTIONS = frozenset((
    "buy", "wallet/charge", "panel/charge", "panel/create",
    "panel/trial", "trial", "wallet/transfer", "gift", "ticket",
    "orders/resend", "sub/register-ip", "sub/reset-ip",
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


def _sha(text):
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def ensure_tables(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS miniapp_sessions ("
        "token_hash TEXT PRIMARY KEY, scope TEXT NOT NULL,"
        "telegram_user_id TEXT NOT NULL, username TEXT NOT NULL"
        " DEFAULT '', csrf_hash TEXT NOT NULL,"
        "init_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL,"
        "expires_at INTEGER NOT NULL)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS miniapp_idempotency ("
        "scope TEXT NOT NULL, telegram_user_id TEXT NOT NULL,"
        "idem_key TEXT NOT NULL, response_json TEXT NOT NULL,"
        "created_at INTEGER NOT NULL,"
        "state TEXT NOT NULL DEFAULT 'done',"
        "PRIMARY KEY(scope, telegram_user_id, idem_key))")
    cols = {row[1] for row in conn.execute(
        "PRAGMA table_info(miniapp_idempotency)").fetchall()}
    for column in ("state", "action", "body_hash", "claim_token"):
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
    # Retention/cap pruning deletes oldest-first by created_at;
    # without these it is a full scan on the claim path.
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_miniapp_idem_created "
        "ON miniapp_idempotency(created_at)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_miniapp_idem_user_created "
        "ON miniapp_idempotency(scope, telegram_user_id, "
        "created_at)")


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
        base = (app.cfg.get("central_url") or master.CENTRAL_URL)
        base = str(base).rstrip("/")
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
        if self.bot.is_blocked(conn, user["id"], user["username"]):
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
                "created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
                (_sha(token), self.scope, user["id"],
                 user["username"], _sha(csrf), user["hash"], now,
                 now + SESSION_TTL))
            self.bot.get_user(conn, user["id"], user["username"])
            conn.commit()
        except MiniAppError:
            raise
        except Exception:
            conn.rollback()
            raise MiniAppError("این ورود قبلاً استفاده شده است؛ "
                               "مینی‌اپ را دوباره باز کنید.", 401)
        return {"session": token, "csrf": csrf,
                "expires_in": SESSION_TTL}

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
        if row is None or int(row["expires_at"]) <= now \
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
            "body_hash,claim_token FROM miniapp_idempotency "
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
                try:
                    # Legacy rows may still hold a sensitive
                    # response; never replay it back out.
                    return _idem_stored_response(
                        json.loads(row["response_json"])), None
                except ValueError:
                    raise MiniAppError(
                        "این درخواست قبلاً انجام شده است؛ نتیجه "
                        "را در سفارش‌ها ببینید.", 409)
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
                        cached = _idem_stored_response(
                            json.loads(row["response_json"]))
                    except ValueError:
                        conn.rollback()
                        raise MiniAppError(
                            "این درخواست قبلاً انجام شده است؛ "
                            "نتیجه را در سفارش‌ها ببینید.", 409)
                    conn.rollback()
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
                        "claim_token=? WHERE scope=? AND "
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
                conn = self.app.db()
                try:
                    ensure_tables(conn)
                    conn.execute(
                        "UPDATE miniapp_idempotency SET "
                        "created_at=? WHERE scope=? AND "
                        "telegram_user_id=? AND idem_key=? AND "
                        "state='pending' AND claim_token=?",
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
        conn.execute(
            "UPDATE miniapp_idempotency SET state='done',"
            "response_json=? WHERE scope=? AND "
            "telegram_user_id=? AND idem_key=? AND "
            "claim_token=?",
            (json.dumps(_idem_stored_response(response),
                        ensure_ascii=False), self.scope,
             str(user_id), key, claim_token))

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
            "response_json='' WHERE scope=? AND "
            "telegram_user_id=? AND idem_key=? AND "
            "claim_token=?",
            (self.scope, str(user_id), key, claim_token))

    def _idem_complete(self, conn, user_id, key, response,
                       claim_token=""):
        cur = conn.execute(
            "UPDATE miniapp_idempotency SET state='done',"
            "response_json=? WHERE scope=? AND "
            "telegram_user_id=? AND idem_key=? AND "
            "claim_token=?",
            (json.dumps(_idem_stored_response(response),
                        ensure_ascii=False), self.scope,
             str(user_id), key, claim_token))
        self._idem_prune(conn, user_id, self.app.now())
        conn.commit()
        return cur.rowcount > 0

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
        if self.scope == MAIN:
            rows = conn.execute(
                "SELECT * FROM gateways WHERE enabled=1 AND "
                "approval_status='approved' AND "
                "owner_reseller_id=''").fetchall()
        else:
            rows = conn.execute(
                "SELECT DISTINCT g.* FROM gateways g JOIN nodes n "
                "ON n.gateway_id=g.id JOIN reseller_nodes rn "
                "ON rn.node_id=n.id WHERE rn.reseller_id=? AND "
                "g.enabled=1 AND g.approval_status='approved'",
                (self.scope,)).fetchall()
            own = conn.execute(
                "SELECT * FROM gateways WHERE enabled=1 AND "
                "approval_status='approved' AND owner_reseller_id=?",
                (self.scope,)).fetchall()
            rows = list(rows) + [g for g in own
                                 if g["id"] not in
                                 {r["id"] for r in rows}]
        return any(master.gateway_serving(
            conn, g, self.app.now(),
            "" if self.scope == MAIN else self.scope)
            for g in rows)

    def _sub_json(self, conn, user):
        now = self.app.now()
        cap = int(user["traffic_cap_bytes"] or 0)
        url = dns_sales.subscription_url(self.app, conn, user,
                                         self.scope)
        password = ""
        if user["reg_password_enc"]:
            password = master.decrypt_secret(
                self.app, user["reg_password_enc"]) or ""
        ips = master.parse_registered_ips(user["registered_ip"]) \
            if hasattr(master, "parse_registered_ips") else \
            [i for i in (user["registered_ip"] or "").split(",") if i]
        return {
            "id": user["id"], "username": user["username"],
            "status": master.effective_user_status_key(
                conn, user, now),
            "expires_at": user["expires_at"],
            "expires_text": dns_sales.fmt_jalali_ts(user["expires_at"])
            if user["expires_at"] else "نامحدود",
            "days_left": max(0, (int(user["expires_at"]) - now +
                                 86399) // 86400)
            if user["expires_at"] else None,
            "usage_text": master.human_bytes(
                int(user["usage_bytes"] or 0)),
            "cap_text": master.human_bytes(cap) if cap else "نامحدود",
            "max_clients": max(1, min(5, int(
                user["max_clients"] or 1))),
            "registered_ips": ips,
            "subscription_url": url,
            "reg_password": password,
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
                "login_url": master.reseller_login_url(
                    self.app, conn),
            }
        return {
            "sellable": sellable, "card": card, "panel": panel,
            "cap_reached": dns_sales.panel_sales_cap_reached(conn),
            "min_balance": dns_sales.panel_min_balance(conn),
            # The trial button must disappear once used (or
            # when a panel already exists / panel sales are
            # off): the action would only reject it.
            "trial_days": int(self.settings_cache.get(
                "panel_trial_days") or 0) if (
                    hasattr(self, "settings_cache")
                    and sellable and existing is None
                    and not self._trial_claimed(
                        conn, "main-panel", user_id)) else 0,
        }

    def bootstrap(self, conn, user):
        settings = self.settings(conn)
        self.settings_cache = settings
        if self.bot.is_blocked(conn, user["id"],
                               user["username"]):
            raise MiniAppError("دسترسی شما محدود شده است.", 403)
        if dns_sales.feature_on(settings, "rules") and \
                not self.bot.rules_ok(conn, settings, user["id"],
                                      user["username"]):
            # Nothing sellable/personal leaks before the rules
            # are accepted: no offers, card, subs, wallet or
            # panel data, only what the rules screen renders.
            cfg0 = settings.get("config") or {}
            return {
                "brand": settings.get("brand") or
                "فروشگاه اشتراک",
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
                "rules": dns_sales.rules_text(settings, "fa"),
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
                "appearance": cfg0.get("appearance") or {},
                "section_banners": {}, "start_banner": "",
                "texts": {}, "profile_layout": {},
                "menu_layout": {}, "trust_channel": {},
                "misc": {}, "panel": None,
                "is_main": self.scope == MAIN,
            }
        cfg = settings.get("config") or {}
        offers = []
        if dns_sales.kind_allowed(conn, self.scope, "dns"):
            for offer in dns_sales.list_offers(
                    conn, self.scope, "dns", enabled_only=True):
                if not dns_sales.offer_sellable(
                        conn, self.scope, offer):
                    continue
                offers.append({
                    "id": offer["id"],
                    "title": dns_sales.offer_title(offer, "fa"),
                    "summary": dns_sales.offer_summary(
                        offer, "fa",
                        price=dns_sales.offer_price(conn, offer)),
                    "price": dns_sales.offer_price(conn, offer),
                    "months": int(offer["duration_months"] or 0),
                    "days": int(offer["duration_days"] or 0),
                    "duration_text": master.duration_text(
                        offer["duration_months"],
                        offer["duration_days"], "fa").translate(
                            str.maketrans(
                                "0123456789", "۰۱۲۳۴۵۶۷۸۹")),
                    "cap_text": dns_sales.format_traffic_cap(
                        offer["traffic_cap_bytes"], "fa"),
                    "max_clients": max(1, min(5, int(
                        offer["max_clients"] or 1))),
                    "category": dns_sales.offer_category(offer)
                    or "گیمینگ",
                })
        subs = [self._sub_json(conn, u)
                for u in self.bot.my_subs(conn, user["id"])]
        orders = [{
            "code": dns_sales.order_code(o["id"]), "id": o["id"],
            "title": o["offer_title"] or o["kind"],
            "price": int(o["price"] or 0), "status": o["status"],
            "payment_method": o["payment_method"],
            "wallet_amount": dns_sales.order_wallet_amount(o),
            "external_amount":
                dns_sales.order_external_amount(o),
            "status_text": master.order_status_label(
                o["status"], "fa"),
            "created_text": dns_sales.fmt_jalali_ts(o["created_at"]),
            "reject_reason": (dns_sales.REJECT_REASONS.get(
                o["reject_reason"], ("", ""))[0]
                if o["status"] == "rejected" else ""),
        } for o in conn.execute(
            "SELECT * FROM sales_orders WHERE owner=? AND "
            "telegram_user_id=? ORDER BY created_at DESC LIMIT 10",
            (self.scope, str(user["id"]))).fetchall()]
        wallet_txs = [{
            "amount": int(t["amount"] or 0), "kind": t["kind"],
            "kind_label": dns_sales.wallet_tx_label(t["kind"]),
            "created_text": dns_sales.fmt_jalali_ts(t["created_at"]),
        } for t in conn.execute(
            "SELECT * FROM sales_wallet_tx WHERE scope=? AND "
            "telegram_user_id=? ORDER BY created_at DESC LIMIT 10",
            (self.scope, str(user["id"]))).fetchall()]
        tickets = [{
            "text": (t["text"] or "")[:300], "status": t["status"],
            "status_text": dns_sales.ticket_status_text(
                t["status"], "fa"),
            "reply": ((t["reply_text"] or "")[:3000]
                      if "reply_text" in t.keys() else ""),
            "department": (t["department"] if
                           "department" in t.keys() else "") or "",
            "created_text": dns_sales.fmt_jalali_ts(t["created_at"]),
            "answered_text": dns_sales.fmt_jalali_ts(
                t["answered_at"]) if t["answered_at"] else "",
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
        methods = [{"id": m, "label": label} for m, label in
                   dns_sales.payment_methods(settings, "dns")]
        charge_methods = [{"id": m, "label": label} for m, label in
                          dns_sales.payment_methods(settings, "wallet")]
        panel_methods = [{"id": m, "label": label} for m, label in
                         dns_sales.payment_methods(
                             settings, "panel_wallet")] \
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
            "brand": settings.get("brand") or
            ("RMD PANEL" if self.scope == MAIN
             else "فروشگاه اشتراک"),
            "features": {name: dns_sales.feature_on(settings, name)
                         for name in ("rules", "trial", "referral",
                                      "wallet", "tickets", "miniapp",
                                      "support")},
            "education": self.bot.education_items(settings),
            "ticket_departments": list(
                cfg.get("ticket_departments") or ["فروش"]),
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
            "rules": dns_sales.rules_text(settings, "fa"),
            "faq": dns_sales.faq_text(settings, "fa"),
            "welcome": dns_sales.welcome_text(settings, "fa"),
            "support": settings.get("support") or "",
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
                "holder": settings.get("card_holder") or "",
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
            "appearance": cfg.get("appearance") or {},
            "section_banners": {
                key: value for key, value in
                (cfg.get("section_banners") or {}).items()
                if key in ("start", "buy", "wallet", "trust")},
            "start_banner": dns_sales.section_banner(
                settings, "start"),
            "texts": {key: dns_sales.custom_text(settings, key)
                      for key in dns_sales.TEXT_CATALOG},
            "profile_layout": cfg.get("profile_layout") or {},
            "menu_layout": cfg.get("menu_layout") or {},
            "trust_channel": (
                cfg.get("trust_channel") or {}
                if (cfg.get("trust_channel") or {}).get("enabled")
                and (cfg.get("trust_channel") or {}).get(
                    "show_button") else {}),
            "misc": cfg.get("misc") or {},
            "panel": self._panel_json(conn, user["id"]),
            "is_main": self.scope == MAIN,
        }
        conn.commit()
        return data

    # -- actions ---------------------------------------------------------
    def _gate(self, conn, settings, user):
        if self.bot.is_blocked(conn, user["id"], user["username"]):
            raise MiniAppError("دسترسی شما محدود شده است.", 403)
        if dns_sales.feature_on(settings, "rules") and \
                not self.bot.rules_ok(conn, settings, user["id"],
                                      user["username"]):
            raise MiniAppError("اول قوانین را قبول کنید.", 403)

    def _join_gate(self, conn, settings, user):
        if self.bot.is_admin(settings, user["id"], conn):
            return
        missing = self.bot.join_missing(
            settings, settings["token"], user["id"])
        if missing:
            raise MiniAppError(
                "برای خرید اول در کانال‌های ربات عضو شوید: " +
                "، ".join(c.get("title") or c.get("chat")
                          for c in missing), 403)

    def _pay(self, conn, settings, user, kind, amount, method,
             create, discount_code="", discount_off=0):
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
                    dns_sales.method_disabled_text("fa"))
            if not dns_sales.payment_method_enabled(
                    settings, base, kind) or not \
                    dns_sales.payment_method_enabled(
                        settings, "wallet", kind):
                raise MiniAppError(
                    dns_sales.method_disabled_text("fa"))
            balance = dns_sales.wallet_balance(
                conn, self.scope, user["id"])
            if not 0 < balance < amount:
                raise MiniAppError(
                    "پرداخت ترکیبی وقتی ممکن است که موجودی کیف "
                    "پول بیشتر از صفر و کمتر از مبلغ سفارش باشد.")
        elif not dns_sales.payment_method_enabled(
                settings, method, kind):
            raise MiniAppError(dns_sales.method_disabled_text("fa"))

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
                    self.app, conn, order["id"], "wallet", lang="fa")
            except dns_sales.ProvisionError as exc:
                conn.rollback()
                raise MiniAppError(
                    "تحویل انجام نشد و مبلغ برگشت: %s" % exc)
            conn.execute(
                "UPDATE sales_orders SET delivered_at=? WHERE id=?",
                (self.app.now(), order["id"]))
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
                            "fa", has_other=bool(others)))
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
            self.bot.notify_admin_order(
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
                         "message": "✅ رسید تأیید و تحویل "
                                    "انجام شد؛ جزئیات در ربات "
                                    "ارسال شد."}, **shares)
            split_line = dns_sales.order_split_text(order)
            return dict(
                {"status": "pending",
                 "order_code": dns_sales.order_code(order["id"]),
                 "message": "🧾 رسید ثبت شد و در انتظار تأیید "
                            "مدیر است." +
                            (("\n" + split_line)
                             if split_line else "")}, **shares)
        if base.startswith("gateway:"):
            gateway_id = base.split(":", 1)[1]
            import gateways as gw
            order = make(method, None if split else 0)
            self._idem_checkpoint(conn, {
                "status": "pending",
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
            conn.execute(
                "UPDATE sales_orders SET gateway_ref=?,updated_at=? "
                "WHERE id=?", (ref, self.app.now(), order["id"]))
            conn.commit()
            split_line = dns_sales.order_split_text(order)
            return {"status": "pending",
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
        if camp > off:
            off, used = camp, ""
        first = dns_sales.first_buy_off(conn, settings,
                                        user["id"], base)
        if first > off:
            off, used = first, dns_sales.FIRST_BUY_CODE
        return max(0, base - off), off, used

    def action(self, conn, req, user, name, body):
        settings = self.settings(conn)
        self.settings_cache = settings
        body = body if isinstance(body, dict) else {}
        if self.bot.is_blocked(conn, user["id"],
                               user["username"]):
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
            if offer is None or offer["kind"] != "dns" or \
                    not dns_sales.offer_sellable(
                        conn, self.scope, offer):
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
                        conn, self.scope, offer):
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
                    dns_sales.fmt_price(amount)}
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
                    dns_sales.fmt_price(amount)}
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
            conn.execute(
                "INSERT INTO dns_trial_claims(scope,telegram_user_id,"
                "user_id,created_at) VALUES(?,?,?,?)",
                (self.scope, str(uid), sub["id"], self.app.now()))
            delivery = dns_sales.dns_delivery_text(
                self.app, conn, sub, self.scope, "fa")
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
                department = departments[0]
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
                            "message": "✅ رسید تأیید و تحویل "
                                       "انجام شد؛ جزئیات در ربات "
                                       "ارسال شد."}
            return {"status": "pending",
                    "order_code": dns_sales.order_code(order["id"]),
                    "message": "🧾 رسید جدید ثبت شد."}
        if name in ("sub/register-ip", "sub/reset-ip",
                    "sub/auto-renew"):
            sub = master.get_node_user(conn, body.get("sub_id", ""))
            owner = "" if self.scope == MAIN else self.scope
            if sub is None or str(sub["telegram_user_id"]) != \
                    str(uid) or (sub["reseller_id"] or "") != owner:
                raise MiniAppError("اشتراک پیدا نشد.", 404)
            if name == "sub/auto-renew":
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
            if name == "sub/reset-ip":
                conn.execute(
                    "UPDATE node_users SET registered_ip='',"
                    "updated_at=? WHERE id=?",
                    (self.app.now(), sub["id"]))
                node = master.get_logical_node(conn, sub["node_id"])
                if node is not None:
                    master.bump_gateway_config(
                        conn, node["gateway_id"], self.app.now())
                result = {"message": "🧹 IP ثبت‌شده پاک شد."}
                self._idem_checkpoint(conn, result)
                conn.commit()
                return result
            password = str(body.get("password") or "")
            expected = sub["reg_password_hash"] or ""
            if not expected or not hmac.compare_digest(
                    master.node_secret_hash(password), expected):
                raise MiniAppError("رمز ثبت IP اشتباه است.", 403)
            if master.user_status_key(sub, self.app.now()) != "active":
                raise MiniAppError("این اشتراک فعال نیست.")
            try:
                current_ip = str(ipaddress.ip_address(req.ip))
            except ValueError:
                raise MiniAppError("IP شما خوانده نشد.")
            ips = [i for i in (sub["registered_ip"] or "").split(",")
                   if i]
            cap = max(1, int(sub["max_clients"] or 1))
            action = str(body.get("ip_action") or "register")
            if not action.startswith("delete:") and \
                    current_ip not in ips and any(
                        current_ip in master.parse_registered_ips(
                            row[0])
                        for row in conn.execute(
                            "SELECT registered_ip FROM node_users "
                            "WHERE node_id=? AND id<>? AND "
                            "registered_ip<>''",
                            (sub["node_id"], sub["id"])).fetchall()):
                raise MiniAppError(
                    "این IP قبلاً برای اشتراک دیگری روی همین "
                    "سرور ثبت شده است؛ اگر IP شماست با پشتیبانی "
                    "در تماس باشید.")
            if action.startswith("delete:"):
                delete_ip = action.split(":", 1)[1]
                if delete_ip not in ips:
                    raise MiniAppError("این IP ثبت نشده است.", 404)
                ips = [i for i in ips if i != delete_ip]
                message = "IP حذف شد."
            elif current_ip in ips:
                message = "IP شما از قبل ثبت شده است."
            elif len(ips) < cap:
                # Replace with room to spare is a plain add:
                # never drop an existing IP needlessly.
                ips.append(current_ip)
                message = "✅ IP شما ثبت شد."
            elif cap == 1 or action == "replace":
                ips = ips[1:] + [current_ip] if ips else [current_ip]
                message = "✅ IP شما ثبت شد؛ قدیمی‌ترین IP حذف شد."
            else:
                raise MiniAppError(
                    "سقف IP پر است؛ یک IP را حذف کنید یا "
                    "قدیمی‌ترین را جایگزین کنید.")
            conn.execute(
                "UPDATE node_users SET registered_ip=?,updated_at=? "
                "WHERE id=?", (",".join(ips), self.app.now(),
                               sub["id"]))
            node = master.get_logical_node(conn, sub["node_id"])
            if node is not None:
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
                    self.app, conn, reseller, username, password, "fa")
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
                offer = {"duration_months": 0, "duration_days": days,
                         "allowed_plans": '["gaming"]',
                         "plan": "gaming",
                         "max_users": int(settings.get(
                             "panel_trial_max_users") or 5),
                         "traffic_cap_bytes": 0,
                         "panel_trial": True}
                reseller, username, password = \
                    dns_sales.provision_reseller(
                        self.app, conn, offer, uid, user["username"])
                conn.execute(
                    "INSERT INTO dns_trial_claims(scope,"
                    "telegram_user_id,user_id,created_at) "
                    "VALUES(?,?,?,?)",
                    ("main-panel", str(uid), reseller["id"],
                     self.app.now()))
                delivery = dns_sales.reseller_delivery_text(
                    self.app, conn, reseller, username, password, "fa")
                result = {"message": "🎁 تست رایگان پنل فعال شد.",
                          "delivery": _plain(delivery)}
                self._idem_checkpoint(conn, result)
                conn.commit()
                return result
            if name == "panel/charge":
                reseller = self.bot._my_panel(conn, uid)
                if reseller is None:
                    raise MiniAppError("اول پنل بسازید.", 404)
                amount = _amount(body.get("amount"))
                prices = master.payg_prices(conn)
                if amount < prices["min_charge"]:
                    raise MiniAppError(
                        "حداقل شارژ کیف پول پنل %s تومان است." %
                        "{:,}".format(prices["min_charge"]))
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
        return int(text) if text.isdigit() else 0
    return 0


def _plain(text):
    text = re.sub(r"</?code>", "", str(text or ""))
    text = re.sub(r"</?b>", "", text)
    return html.unescape(text)


def handle_miniapp(app, req, conn, scope, action=None):
    """WSGI entry: page (GET) + JSON API (POST/GET)."""
    mini = MiniApp(app, scope, transport=app.telegram_transport())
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
        if action == "bootstrap":
            if req.method != "GET":
                raise MiniAppError("درخواست نامعتبر است.", 405)
            return master.json_respond(
                req, 200, mini.bootstrap(conn, user))
        if req.method != "POST" or not isinstance(req.json_body,
                                                  dict):
            raise MiniAppError("درخواست نامعتبر است.")
        result = mini.action(conn, req, user, action, req.json_body)
        return master.json_respond(req, 200, result)
    except MiniAppError as exc:
        conn.rollback()
        return master.json_respond(req, exc.status,
                                   {"error": str(exc)})
    except dns_sales.ProvisionError as exc:
        conn.rollback()
        return master.json_respond(req, 400, {"error": str(exc)})


def page_html(scope):
    scope_json = json.dumps(scope or MAIN)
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
header{display:flex;align-items:center;gap:10px;padding:6px 2px 14px;min-width:0}header>div{min-width:0}h1{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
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
.price{color:var(--accent,#00e5ff);font-weight:800}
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
nav button.active{background:#0d2129;color:var(--accent,#00e5ff)}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--accent,#00e5ff);outline-offset:2px}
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
a{color:var(--accent,#00e5ff)}a.btn-link{display:block;text-align:center;text-decoration:none;font-family:inherit;cursor:pointer;border-radius:13px;padding:12px 16px;font-size:14px;font-weight:700;background:linear-gradient(135deg,#00c2ff,#00e5a0);color:#02141a}a.btn-link.ghost{background:#0d1821;color:#cfeef5;border:1px solid #213845}.banner{width:100%;max-height:220px;object-fit:cover;border-radius:18px;margin:0 0 12px;display:block}.logo img{width:100%;height:100%;object-fit:contain;border-radius:13px}
</style></head><body>
<div class="wrap">
<header><div class="logo" id="logo">__LOGO__</div><div><h1 id="brand">DNS گیمینگ</h1>
<div class="sub">مینی‌اپ فروش اشتراک</div></div>
<div class="pill" id="srvPill" style="display:none"><span class="dot" id="srvDot"></span><span id="srvText"></span></div></header>
<main id="view" tabindex="-1"><div class="card"><div class="empty">در حال ورود امن از تلگرام…</div></div></main>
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
function setServerOnline(v){lastServerOnline=!!v;$("srvPill").style.display="";$("srvDot").className="dot"+(v?" on":"");$("srvText").textContent=v?"سرورها: آنلاین":"سرورها: آفلاین";}
const $=id=>document.getElementById(id);
const esc=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fa=n=>Number(n||0).toLocaleString("fa-IR");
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
async function fetchJson(url,opt){
 const ctl=("AbortController" in window)?new AbortController():null;
 const timer=ctl?setTimeout(()=>ctl.abort(),15000):null;
 try{
  const r=await fetch(url,Object.assign({cache:"no-store"},opt,ctl?{signal:ctl.signal}:{}));
  const j=await r.json().catch(()=>({}));
  if(!r.ok){const e=new Error(j.error||"خطا رخ داد.");e.status=r.status;throw e;}
  return j;
 }catch(e){
  if(e&&e.name==="AbortError")throw new Error("اتصال طول کشید؛ اینترنت را بررسی کنید و دوباره تلاش کنید.");
  if(e instanceof TypeError)throw new Error("اتصال به سرور برقرار نشد؛ دوباره تلاش کنید.");
  throw e;
 }finally{if(timer)clearTimeout(timer);}}
async function api(path,body,retried){
 const opt={method:body===undefined?"GET":"POST",
  headers:{"Authorization":"Bearer "+session,"X-CSRF-Token":csrf}};
 if(body!==undefined){opt.headers["Content-Type"]="application/json";opt.body=JSON.stringify(body);}
 try{return await fetchJson("/miniapp/api/"+path,opt);}
 catch(e){
  // Session expired mid-use: silently re-auth with the signed
  // initData and retry once instead of failing the action.
  if(!retried&&e.status===401&&tg&&tg.initData){
   session="";csrf="";
   store.del("rmd_mini_session_"+SCOPE);
   store.del("rmd_mini_csrf_"+SCOPE);
   await exchangeAuth();
   return api(path,body,true);}
  throw e;}}
function showError(msg){
 $("view").innerHTML='<div class="card"><div class="empty">⚠️ '+esc(msg)+
 '<br><br><button onclick="retryAuth()">تلاش دوباره</button></div></div>';}
window.retryAuth=()=>{session="";csrf="";
 store.del("rmd_mini_session_"+SCOPE);store.del("rmd_mini_csrf_"+SCOPE);
 $("view").innerHTML='<div class="card"><div class="empty">در حال ورود امن از تلگرام…</div></div>';
 auth().catch(e=>showError(e.message));};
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
  catch(e){session="";csrf="";
   store.del("rmd_mini_session_"+SCOPE);
   store.del("rmd_mini_csrf_"+SCOPE);}}
 await exchangeAuth();
 await load();}
async function exchangeAuth(){
 const init=tg?tg.initData:"";
 if(!init)throw new Error("این مینی‌اپ را از داخل ربات تلگرام باز کنید.");
 const j=await fetchJson("/miniapp/api/auth",{method:"POST",
  headers:{"Content-Type":"application/json"},
  body:JSON.stringify({scope:SCOPE,init_data:init})});
 session=j.session;csrf=j.csrf;
 store.set("rmd_mini_session_"+SCOPE,session);
 store.set("rmd_mini_csrf_"+SCOPE,csrf);}
async function load(){data=await api("bootstrap?scope="+encodeURIComponent(SCOPE));render();}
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
 const items=[["home","🏠 خانه","خانه"],["buy","🛒 خرید","خرید"],
  ["subs","🎮 اشتراک","اشتراک من"]];
 if(!data||!data.features||data.features.wallet)
  items.push(["wallet","👛 کیف پول","کیف پول"]);
 items.push(["more","📚 آموزش","آموزش"]);
 if(data&&data.panel&&(data.panel.sellable||data.panel.panel))
  items.splice(3,0,["panel","👑 پنل","پنل نمایندگی"]);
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
async function copyText(t){
 t=String(t==null?"":t);
 if(!t){toast("متنی برای کپی نیست.",1);return;}
 try{if(navigator.clipboard&&window.isSecureContext!==false){
   await navigator.clipboard.writeText(t);
   toast("کپی شد ✅");return;}}catch(e){}
 // Fallback for Telegram webviews without clipboard API.
 const savedFocus=captureFocus();
 try{const ta=document.createElement("textarea");
  ta.value=t;ta.setAttribute("readonly","");
  ta.style.position="fixed";ta.style.opacity="0";
  document.body.appendChild(ta);ta.select();
  ta.setSelectionRange(0,t.length);
  const ok=document.execCommand("copy");
  document.body.removeChild(ta);
  restoreFocus(savedFocus);
  if(ok){toast("کپی شد ✅");return;}}catch(e){
  restoreFocus(savedFocus);}
 toast("کپی خودکار نشد؛ متن را نگه دارید و دستی کپی کنید.",1);}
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
  '<p class="muted">این اطلاعات را همین حالا کپی و نگه دارید؛ '+
  'رمز پنل بعداً نشان داده نمی‌شود.</p>'+
  '<button class="block" onclick="copyText(window.deliveryText)">'+
  '📋 کپی اطلاعات تحویل</button><br>'+
  '<button class="ghost block" onclick="closeSheet()">بستن</button>');}
function showResult(r){
 if(r&&r.delivery)showDelivery(r.message||"انجام شد.",r.delivery);
 else toast((r&&r.message)||"انجام شد.");}
function banner(sec){const b=(data.section_banners||{})[sec]||
 (sec==="start"?data.start_banner:"");
 return b?'<img class="banner" alt="" src="'+esc(b)+'">':"";}
function trustCard(){const t=data.trust_channel||{};
 return t.link?'<div class="card"><h2>✅ '+esc(t.title||
 "کانال اعتماد خرید")+'</h2><p class="muted">'+
 esc((data.texts||{}).trust_intro||"")+
 '</p><a class="btn-link ghost" href="'+esc(t.link)+'" target="_blank" rel="noopener">'+
 'مشاهده کانال اعتماد</a></div>':"";}
function render(){
 if(!data)return;
 const savedFocus=captureFocus();
 $("brand").textContent=data.brand;
 const ap=data.appearance||{};
 if(ap.accent_color)document.documentElement.style.setProperty(
  "--accent",ap.accent_color);
 const logo=ap.panel_logo_url||ap.logo_url;
 if(logo)$("logo").innerHTML='<img alt="" src="'+esc(logo)+'">';
 setServerOnline(data.server_online);
 nav();
 if(!data.rules_accepted){$("view").innerHTML=
  '<div class="card"><h2>📜 قوانین خرید</h2><pre>'+esc(data.rules)+
  '</pre><br><button class="block" id="acceptRulesBtn" onclick="acceptRules()">قوانین را قبول دارم</button></div>';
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
 toast("قوانین قبول شد، اما تازه‌سازی صفحه نشد؛ مینی‌اپ را دوباره باز کنید.",1);}};
function offerCard(o,renew){
 return '<div class="card"><div class="row"><h2 style="margin:0">🎮 '+esc(o.title)+
 '</h2><span class="spacer"></span><span class="price">'+fa(o.price)+' تومان</span></div>'+
 '<p class="muted"><span class="chip">'+esc(o.category||"گیمینگ")+'</span> مدت: '+esc(o.duration_text||((o.months?fa(o.months)+" ماه":"")+(o.months&&o.days?" + ":"")+(o.days?fa(o.days)+" روز":"")))+
 ' · حجم: '+esc(o.cap_text)+' · دستگاه: '+fa(o.max_clients)+'</p>'+
 '<button class="block" onclick="checkout(\\''+o.id+"','"+(renew||"")+'\\')">'+
 (renew?"🔁 تمدید با این پلن":"🛒 خرید")+"</button></div>";}
function groupedOffers(renew){
 const cats=[];data.offers.forEach(o=>{const c=o.category||"گیمینگ";if(!cats.includes(c))cats.push(c);});
 return cats.map(c=>'<h2 style="font-size:14px;margin:14px 2px 8px">— '+esc(c)+'</h2>'+
  data.offers.filter(o=>(o.category||"گیمینگ")===c).map(o=>offerCard(o,renew)).join("")).join("");}
function vHome(){
 let h=banner('start');
 if(data.wallet&&data.wallet.enabled)h+='<div class="card"><div class="row"><div><div class="muted">موجودی کیف پول</div>'+
 '<div class="big">'+fa(data.wallet.balance)+' تومان</div></div><span class="spacer"></span>'+
 '<button class="ghost" onclick="go(\\'wallet\\')">شارژ</button></div></div>';
 if(data.subs.length){const s=data.subs[0];
  h+='<div class="card"><h2>🎮 اشتراک شما</h2><p class="muted">'+esc(s.username)+
  ' · '+(s.status==="active"?"✅ فعال":"⛔ غیرفعال/منقضی")+' · انقضا: '+esc(s.expires_text)+
  '</p><button class="block ghost" onclick="go(\\'subs\\')">مشاهده اشتراک</button></div>';}
 if(data.trial_days)h+='<div class="card"><h2>🎁 تست رایگان</h2><p class="muted">'+
  fa(data.trial_days)+' روز تست DNS گیمینگ، بدون پرداخت.</p>'+
  '<button class="block" onclick="claimTrial()">فعال‌کردن تست</button></div>';
 h+='<h2 style="font-size:15px;margin:16px 2px 10px">پلن‌های گیمینگ</h2>';
 h+=data.offers.length?groupedOffers(""):
  '<div class="card"><div class="empty">فعلاً پلنی برای فروش فعال نیست.</div></div>';
 h+=trustCard();$("view").innerHTML=h;}
function vBuy(){
 $("view").innerHTML=banner('buy')+'<h2 style="font-size:15px;margin:4px 2px 10px">'+esc((data.texts||{}).buy_intro||'خرید اشتراک DNS گیمینگ')+'</h2>'+
 (data.offers.length?groupedOffers(""):
 '<div class="card"><div class="empty">فعلاً پلنی برای فروش فعال نیست.</div></div>');}
function vSubs(){
 if(subView==="hub"){const showPanels=data.panel&&
   (data.panel.sellable||data.panel.panel);
  $("view").innerHTML=
  '<div class="card"><h2>🎮 اشتراک‌ها و پنل‌های من</h2>'+
  '<p class="muted">کدام را می‌خواهید ببینید؟</p>'+
  (showPanels?'<button class="block" onclick="subGo(\\'panels\\')">👑 پنل‌های من</button><br>':"")+
  '<button class="block ghost" onclick="subGo(\\'subs\\')">🎮 اشتراک‌های من</button></div>';return;}
 if(subView==="panels"){vPanel();return;}
 if(!data.subs.length){$("view").innerHTML=
  '<div class="card"><h2>🎮 اشتراک‌های من</h2><div class="empty">هنوز اشتراکی ندارید.<br>قدم بعدی: یک پلن گیمینگ بخرید.<br><br>'+
  '<button onclick="go(\\'buy\\')">خرید اشتراک</button></div></div>';return;}
 $("view").innerHTML=data.subs.map(s=>
 '<div class="card"><div class="row"><h2 style="margin:0">🎮 '+esc(s.username)+'</h2>'+
 '<span class="spacer"></span><span class="chip'+(s.status==="active"?"":" off")+'">'+
 (s.status==="active"?"فعال":"غیرفعال/منقضی")+'</span></div>'+
 '<p class="muted">انقضا: '+esc(s.expires_text)+(s.days_left!=null?" · "+fa(s.days_left)+" روز مانده":"")+
 '<br>مصرف: '+esc(s.usage_text)+' از '+esc(s.cap_text)+' · دستگاه: '+fa(s.max_clients)+
 '<br>IP ثبت‌شده ('+fa(s.registered_ips.length)+' از '+fa(s.max_clients)+'):</p>'+
 (s.registered_ips.length?s.registered_ips.map(ip=>
  '<div class="row"><span class="mono" style="flex:1;margin:2px 0">'+esc(ip)+'</span>'+
  '<button class="danger" onclick="confirmDeleteIp(\\''+s.id+'\\',\\''+esc(ip)+'\\')">حذف</button></div>').join("")
  :'<p class="muted">—</p>')+
 '<span class="muted">لینک اشتراک</span><div class="mono">'+esc(s.subscription_url)+'</div>'+
 '<div class="row"><button class="ghost" onclick="copySub(\\''+s.id+'\\',\\'subscription_url\\')">📋 کپی لینک</button>'+
 '<a class="btn-link ghost" href="'+esc(s.subscription_url)+'" target="_blank" rel="noopener">بازکردن</a></div>'+
 '<label for="pw-'+s.id+'">رمز ثبت IP</label>'+
 '<div class="row"><input id="pw-'+s.id+'" type="password" '+
 'autocomplete="off" value="'+esc(s.reg_password||"")+'" '+
 'placeholder="رمز ثبت IP" style="flex:1;min-width:140px">'+
 '<button onclick="registerIp(\\''+s.id+'\\')">ثبت IP من</button>'+
 (s.registered_ips.length>=s.max_clients?
  '<button class="ghost" onclick="confirmReplaceIp(\\''+s.id+'\\')">جایگزینی قدیمی‌ترین</button>':"")+
 '</div>'+
 '<div class="row" style="margin-top:8px"><button class="ghost" onclick="renewSub(\\''+s.id+'\\')">🔁 تمدید</button>'+
 '<button class="ghost" onclick="autoRenew(\\''+s.id+"',"+(!s.auto_renew)+')">'+
 (s.auto_renew?"🔕 خاموش‌کردن تمدید خودکار":"🔔 تمدید خودکار از کیف پول")+'</button>'+
 '<button class="danger" onclick="confirmResetIp(\\''+s.id+'\\')">🧹 بازنشانی IP</button></div></div>'
 ).join("");}
window.renewSub=id=>{$("view").innerHTML=
 '<h2 style="font-size:15px;margin:4px 2px 10px">تمدید اشتراک</h2>'+
 (data.offers.length?groupedOffers(id):
  '<div class="card"><div class="empty">فعلاً پلنی برای تمدید فعال نیست.<br><br>'+
  '<button class="ghost" onclick="go(\\'subs\\')">بازگشت به اشتراک من</button></div></div>');
 window.scrollTo(0,0);};
function vWallet(){
 const w=data.wallet;
 const pr=data.profile||{};
 const vals={id:'شناسه: <span dir="ltr">'+esc(pr.telegram_user_id||"")+'</span>',
 referral_code:'کد معرف: '+esc(pr.referral_code||""),
 username:'یوزرنیم: '+(pr.username?'@'+esc(pr.username):'—'),
 subs:'اشتراک DNS: '+fa(pr.subs),orders:'سفارش: '+fa(pr.orders),
 invited:'زیرمجموعه: '+fa(pr.invited),
 balance:'موجودی کیف پول: '+fa(pr.balance)+' تومان',
 transactions:'تراکنش‌های اخیر: '+fa((w.txs||[]).length)};
 const lay=data.profile_layout||{};const hidden=lay.hidden||[];
 const fields=(lay.order||Object.keys(vals)).filter(k=>!hidden.includes(k)&&vals[k]);
 let h=banner('wallet')+'<div class="card"><h2>'+esc((data.texts||{}).wallet_intro||'👤 پروفایل')+
 '</h2><p class="muted">'+fields.map(k=>vals[k]).join('<br>')+'</p></div>';
 h+='<div class="card"><div class="muted">موجودی کیف پول</div><div class="big">'+
 fa(w.balance)+' تومان</div>'+
 ((data.cashback&&data.cashback.card_percent)?
 '<p class="muted">کش‌بک کارت‌به‌کارت: '+fa(data.cashback.card_percent)+'٪</p>':"")+'</div>';
 if(w.enabled){h+='<div class="card"><h2>➕ شارژ کیف پول</h2><div class="grid">'+
  w.charge_amounts.map(a=>'<button class="ghost" onclick="chargeWallet('+a+')">'+
  fa(a)+' تومان</button>').join("")+'</div>'+
  '<label for="chargeAmt">مبلغ دلخواه (تومان)</label><div class="row" style="margin-top:10px"><input id="chargeAmt" inputmode="numeric" '+
  'placeholder="مبلغ دلخواه (تومان)" style="flex:1;min-width:150px">'+
  '<button onclick="chargeWallet(0)">شارژ</button></div>'+
  '<p class="muted">حداقل '+fa(w.min_charge)+' تومان</p></div>';
  h+='<div class="card"><h2>🎁 کد هدیه</h2><div class="row">'+
  '<label for="giftCode">کد هدیه</label><input id="giftCode" placeholder="کد هدیه" style="flex:1;min-width:150px">'+
  '<button onclick="redeemGift()">اعمال</button></div></div>';}
 if(w.enabled)h+='<div class="card"><h2>🔁 انتقال موجودی</h2>'+
  '<p class="muted">فقط به خریدار همین ربات؛ گیرنده باید قبلاً ربات را استارت کرده باشد.</p>'+
  '<label for="transferTarget">شناسه تلگرام گیرنده</label><input id="transferTarget" inputmode="numeric" placeholder="شناسه تلگرام گیرنده">'+
  '<label for="transferAmt">مبلغ انتقال (تومان)</label><input id="transferAmt" inputmode="numeric" placeholder="مبلغ (تومان)">'+
  '<button class="block ghost" onclick="transferWallet()">بررسی و تأیید انتقال</button></div>';
 const r=data.referral;const f=data.features||{};
 if(f.referral!==false)h+='<div class="card"><h2>👥 زیرمجموعه‌گیری</h2><p class="muted">با لینک شما خرید کنند، '+
 fa(r.percent)+'٪ مبلغ خرید به کیف پول شما اضافه می‌شود.<br>دعوت‌شده‌ها: '+fa(r.invited)+
 ' · درآمد: '+fa(r.earned)+' تومان</p>'+
 (r.link?'<div class="mono">'+esc(r.link)+'</div><button class="ghost" onclick="copyReferral()">📋 کپی لینک دعوت</button>':"")+"</div>";
 h+='<div class="card"><h2>🧾 سفارش‌های من</h2>'+
 (data.orders.length?data.orders.map(o=>'<p class="muted"><b>'+esc(o.code)+'</b> · '+
  esc(o.title)+' · '+fa(o.price)+' تومان · '+esc(o.status_text)+
  (o.wallet_amount&&o.external_amount?'<br>👛 از کیف پول: '+fa(o.wallet_amount)+
   ' تومان · پرداخت بیرونی: '+fa(o.external_amount)+' تومان':"")+
  (o.reject_reason?"<br>❌ "+esc(o.reject_reason):"")+
  (o.status==="rejected"&&(o.payment_method==="card"||o.payment_method==="split:card")?'<br><button class="ghost" onclick="resendReceipt(\\''+o.id+
   '\\')">ارسال رسید جدید</button>':"")+"</p>").join(""):
  '<div class="empty">سفارشی ندارید.</div>')+"</div>";
 if(w.txs.length)h+='<div class="card"><h2>آخرین تراکنش‌ها</h2>'+
  w.txs.map(t=>'<p class="muted">'+(t.amount>0?"➕ ":"➖ ")+fa(Math.abs(t.amount))+
  ' تومان · '+esc(t.kind_label||t.kind)+' · '+esc(t.created_text)+"</p>").join("")+"</div>";
 $("view").innerHTML=h;}
function vPanel(){
 const p=data.panel;if(!p||(!p.sellable&&!p.panel)){go("home");return;}
 const c=p.card;
 const details='<details><summary>جزئیات و قیمت‌ها</summary>'+
 '<p class="muted">🎮 گیمینگ · دی‌ان‌اس کاربری '+fa(c.display_dns_price)+' تومان'+
 '<br>🌐 ترافیک نامحدود · 👤 کاربر نامحدود · 📱 دستگاه هر کاربر ۱ تا ۵'+
 '<br>⏱ هزینهٔ ثابت پنل: '+fa(c.fixed_hourly)+' تومان در ساعت'+
 '<br>💵 هر کاربر فعال: '+fa(c.user_hourly)+' تومان در ساعت ('+
 fa(c.monthly_per_user)+' تومان در ماه)'+
 '<br>🔋 فقط به اندازهٔ دقیقه‌های فعال از موجودی پنل کم می‌شود؛ پیش‌پرداخت ندارد.</p></details>';
 let h="";
 if(p.panel){h+='<div class="card"><h2>👑 پنل شما آماده است</h2>'+
  '<p class="muted">اطلاعات ورود پنل نمایندگی شما</p>'+
  '<p>نام پنل: <b dir="ltr">'+esc(p.panel.username)+'</b>'+
  '<br>آدرس ورود: <span dir="ltr">'+esc(p.panel.login_url)+'</span>'+
  '<br>نام کاربری: <b dir="ltr">'+esc(p.panel.username)+'</b>'+
  '<br>رمز عبور: ••••••••••'+
  '<br>موجودی کیف پول پنل: <b>'+esc(p.panel.balance_text)+' تومان</b>'+
  '<br>وضعیت: '+(p.panel.active?"✅ فعال":"⛔ متوقف")+
  '<br>حداقل شارژ: '+fa(c.min_charge)+' تومان</p>'+
  '<div class="grid">'+(c.charge_amounts||[]).map(a=>'<button class="ghost" onclick="chargePanelAmt('+a+')">'+fa(a)+' تومان</button>').join("")+'</div>'+
  '<label for="panelAmt">مبلغ شارژ (تومان)</label><div class="row"><input id="panelAmt" inputmode="numeric" placeholder="مبلغ شارژ (تومان)" '+
  'style="flex:1;min-width:150px"><button onclick="chargePanel()">➕ شارژ کیف پول پنل</button></div>'+
  '<p class="muted">حداقل شارژ: '+fa(c.min_charge)+' تومان</p>'+
  '<a class="btn-link" href="'+esc(p.panel.login_url)+'" target="_blank" rel="noopener">ورود به پنل</a>'+
  '<button class="ghost block" onclick="copyPanelInfo()">📋 کپی آدرس و نام کاربری (بدون رمز)</button>'+
  '<p class="muted"><b>قدم بعدی:</b><br>۱. وارد پنل شوید و رمز را عوض کنید.<br>'+
  '۲. کیف پول پنل را شارژ نگه دارید تا کاربران فعال بمانند.<br>'+
  '۳. ربات فروش و پلن‌ها را از داخل پنل تنظیم کنید.</p>'+
  '<p class="muted">رمز عبور فقط هنگام تحویل یا بازنشانی نشان داده می‌شود؛ آن را برای کسی نفرستید.</p>'+
  details+'</div>';}
 else if(p.cap_reached)h+='<div class="card"><div class="empty">سقف فروش پنل تکمیل شده است.</div></div>';
 else{h+='<div class="card"><h2>👑 پنل‌های من</h2><p class="muted">هنوز پنلی ندارید.</p><h2>ساخت پنل</h2>'+
  '<p class="muted">حداقل '+fa(p.min_balance)+' تومان موجودی کیف پول ربات لازم است؛ همان مبلغ به کیف پول پنل شما منتقل می‌شود.</p>'+
  '<button class="block" onclick="createPanel()">ساخت پنل</button>'+
  (p.trial_days?'<br><button class="ghost block" onclick="panelTrial()">🎁 تست رایگان پنل ('+
   fa(p.trial_days)+' روز)</button>':"")+details+"</div>";}
 $("view").innerHTML=h;}
function vMore(){
 const f=data.features||{};
 let h=banner('trust')+trustCard();

 h+='<div class="card"><h2>📚 آموزش راه‌اندازی DNS</h2>'+
 (data.education||[]).map(e=>'<p class="muted"><b>'+esc(e.title)+'</b><br>'+esc(e.body)+'</p>').join("")+'</div>';
 if(f.support!==false&&f.tickets!==false){h+='<div class="card"><h2>🎫 پشتیبانی</h2>'+
 (data.support?'<p class="muted">پشتیبانی: '+esc(data.support)+"</p>":"")+
 '<label for="ticketDept">دپارتمان</label><select id="ticketDept">'+
 (data.ticket_departments||["فروش"]).map(d=>'<option value="'+esc(d)+'">'+esc(d)+'</option>').join("")+'</select>'+
 '<label for="ticketText">متن تیکت</label><textarea id="ticketText" placeholder="پیام شما برای پشتیبانی…"></textarea>'+
 '<button class="block" onclick="sendTicket()">ارسال تیکت</button>'+
 data.tickets.map(t=>'<p class="muted">🎫 '+esc(t.text)+' · '+
  esc(t.status_text||(t.status==="answered"?"پاسخ داده شد":
   t.status==="closed"?"بسته شد":"باز"))+
  (t.department?" · "+esc(t.department):"")+
  (t.reply?'<br>💬 پاسخ پشتیبانی: '+esc(t.reply):"")+
  "</p>").join("")+"</div>";}
 h+='<div class="card"><h2>❓ سؤالات متداول</h2><pre>'+esc(data.faq)+"</pre></div>";
 if(f.rules!==false)h+='<div class="card"><h2>📜 قوانین</h2><pre>'+esc(data.rules)+"</pre></div>";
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
 if(payCtx.path==="buy")quoteDiscount(false);}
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
   "کیف پول + "+(m.id==="card"?"کارت":m.label)+" ("+
   fa(balance)+" تومان از کیف پول، "+fa(amount-balance)+
   " تومان "+(m.id==="card"?"کارت‌به‌کارت":"آنلاین")+")"});
  shown.push(m);});
 if(!shown.some(m=>m.id===payCtx.method))
  payCtx.method=(shown[0]||{}).id||"";
 const dead=!shown.length;
 let notice="";
 if(cardBlocked)notice='<p class="muted">شماره کارت بعد از '+
  'اولین پرداخت موفق نمایش داده می‌شود؛ '+(dead?
  'فعلاً روش پرداخت دیگری فعال نیست؛ با پشتیبانی در تماس '+
  'باشید تا راه پرداخت اول را بگوید.':
  'برای پرداخت اول از روش‌های دیگر استفاده کنید.')+'</p>';
 else if(dead)notice='<p class="muted">'+
  (payCtx.methods.some(m=>m.id==="wallet")?
   'موجودی کیف پول برای این مبلغ کافی نیست و روش پرداخت '+
   'دیگری فعال نیست؛ با پشتیبانی در تماس باشید.':
   'هیچ روش پرداختی فعال نیست؛ خرید فعلاً ممکن نیست. با '+
   'پشتیبانی در تماس باشید.')+'</p>';
 const discountVal=($("discount")||{}).value||payCtx.discount||"";
 openSheet('<h2 style="margin:0 0 8px">'+esc(payCtx.title)+'</h2>'+
 '<p class="muted">مبلغ قابل پرداخت: <b class="price">'+
 fa(amount)+' تومان</b>'+
 (payCtx.off?'<br>🏷 تخفیف اعمال‌شده: '+fa(payCtx.off)+' تومان':"")+
 (payCtx.allowSplit?'<br>موجودی کیف پول: '+fa(balance)+' تومان':"")+
 '</p>'+notice+(payCtx.extra||"")+
 (payCtx.quoteStale?'<p class="muted" role="status">کد تخفیف '+
  'تغییر کرد؛ مبلغ قبلی باطل شد. برای ادامه «اعمال تخفیف» را '+
  'دوباره بزنید.</p>':"")+
 '<div id="methods" role="radiogroup" '+
 'aria-label="روش پرداخت">'+shown.map(m=>'<button type="button" '+
  'class="method'+
  (m.id===payCtx.method?" sel":"")+'" data-m="'+esc(m.id)+
  '" role="radio" aria-checked="'+
  (m.id===payCtx.method?"true":"false")+'"'+
  (m.id===payCtx.method?' data-autofocus="1"':"")+
  ' onclick="pickMethod(this)">'+
  (m.id==="card"?"💳 ":m.id==="wallet"?"👛 ":
   m.id.indexOf("split:")===0?"👛 ":"🌐 ")+esc(m.label)+
  "</button>").join("")+"</div>"+
 '<div id="cardBox"></div>'+
 '<button class="block" id="payBtn" onclick="submitPay()"'+
 (dead||payCtx.quoteStale?" disabled":"")+'>'+
 (dead?"پرداخت ممکن نیست":payCtx.quoteStale?
  "اول تخفیف را دوباره اعمال کنید":"پرداخت")+
 '</button><br><button class="ghost block" '+
 'onclick="closeSheet()">انصراف</button>');
 const d=$("discount");
 if(d){d.value=discountVal;
  d.addEventListener("input",()=>{
   if(!payCtx||payCtx.path!=="buy"||payCtx.quoteStale)return;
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
 const sel=document.querySelector(".method.sel")||
  document.querySelector(".method");
 if(sel)pickMethod(sel);}
async function quoteDiscount(manual){
 if(!payCtx||payCtx.path!=="buy")return;
 const code=(($("discount")||{}).value||"").trim();
 payCtx.discount=code;
 if(!manual&&code)return;
 try{const q=await api("buy/quote?scope="+
   encodeURIComponent(SCOPE),
   {offer_id:payCtx.body.offer_id,discount_code:code});
  if(!payCtx||payCtx.path!=="buy")return;
  payCtx.quotedCode=code;payCtx.quoteStale=false;
  payCtx.amount=q.amount;payCtx.off=q.off;
  payCtx.balance=q.balance;
  const receipt=($("receipt")||{}).value;
  if(receipt!=null)payCtx.receiptText=receipt;
  renderPaySheet();
  if(manual)toast(q.off?"🏷 تخفیف اعمال شد: "+fa(q.off)+
   " تومان":"تخفیفی روی این مبلغ نیست.");
 }catch(e){if(manual){
   /* A failed re-quote also voids the displayed amount: it may
      belong to a code that no longer applies. */
   if(payCtx&&payCtx.path==="buy"&&!payCtx.quoteStale){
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
  b.setAttribute("aria-checked",b===el?"true":"false");});
 const walletCharge=payCtx.path==="wallet/charge"||
  payCtx.path==="panel/charge";
 const splitCard=payCtx.method==="split:card";
 $("cardBox").innerHTML=(payCtx.method==="card"||splitCard)&&data.card?
  '<p class="muted">'+(splitCard?
   fa(payCtx.balance)+' تومان از کیف پول شما کم می‌شود؛ فقط سهم کارت‌به‌کارت ('+
   fa(payCtx.amount-payCtx.balance)+' تومان) را به کارت زیر واریز کنید و ':
   'مبلغ '+fa(payCtx.amount)+' تومان را کارت‌به‌کارت به کارت زیر واریز کنید و ')+
  (walletCharge?'فقط عکس رسید را انتخاب کنید؛ متن قبول نمی‌شود.':'رسید را متنی وارد کنید.')+
  ' بعد از تأیید مدیر، تحویل خودکار انجام می‌شود.</p><div class="mono">'+
  esc(data.card.number)+'</div><p class="muted">به نام: '+
  esc(data.card.holder)+'</p>'+
  '<button class="ghost" onclick="copyCard()">📋 کپی شماره کارت</button>'+
  (walletCharge?
   '<label for="receiptFile">📷 عکس رسید</label><input type="file" id="receiptFile" accept="image/png,image/jpeg,image/webp">'+
   '<p class="muted" id="receiptName">'+
   esc(payCtx.receiptName||"فقط عکس رسید قبول می‌شود.")+'</p>'
   :'<textarea id="receipt" placeholder="رسید واریزی (متن/شماره پیگیری)…"></textarea>'):"";
 const receipt=$("receipt");
 if(receipt)receipt.value=payCtx.receiptText||"";
 const rf=$("receiptFile");
 if(rf)rf.addEventListener("change",()=>{const f=rf.files[0];if(!f)return;
  if(f.size>600*1024){toast("عکس رسید حداکثر ۶۰۰ کیلوبایت باشد.",1);rf.value="";return;}
  const r=new FileReader();r.onload=()=>{payCtx.receiptImage=r.result;
   payCtx.receiptName="عکس انتخاب شد: "+f.name;
   $("receiptName").textContent=payCtx.receiptName;};
  r.readAsDataURL(f);});};
const digits=v=>String(v||"").replace(/[۰-۹]/g,d=>"۰۱۲۳۴۵۶۷۸۹".indexOf(d)).replace(/[٠-٩]/g,d=>"٠١٢٣٤٥٦٧٨٩".indexOf(d)).replace(/[^0-9]/g,"");
async function submitPay(){
 if(busy||!payCtx||!payCtx.method)return;
 if(payCtx.quoteStale){
  toast("کد تخفیف تغییر کرده است؛ اول «اعمال تخفیف» را دوباره بزنید.",1);
  const d=$("discount");if(d)d.focus();return;}
 /* Card (or split card) needs a receipt: warn while the sheet
    and the typed receipt are still on screen, not after a
    server rejection. Wallet-charge card takes an image only. */
 if(payCtx.method==="card"||payCtx.method==="split:card"){
  const walletCharge=payCtx.path==="wallet/charge"||
   payCtx.path==="panel/charge";
  const receiptText=(($("receipt")||{}).value||"").trim();
  if(walletCharge&&!payCtx.receiptImage){
   invalidField("receiptFile","عکس رسید را انتخاب کنید.");return;}
  if(!walletCharge&&receiptText.length<4&&!payCtx.receiptImage){
   invalidField("receipt",
    "رسید واریزی را وارد کنید (متن/شماره پیگیری).");return;}}
 busy=true;
 const btn=$("payBtn");btn.disabled=true;btn.textContent="در حال انجام…";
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
  btn.textContent="پرداخت";busy=false;return;}
 /* The operation succeeded: from here a refresh failure is NOT
    an operation failure, and the pay button is never re-armed
    for a second charge. */
 store.del(st.storeKey);
 closeSheet();
 showResult(r);
 if(r.payment_url){if(tg&&tg.openLink)tg.openLink(r.payment_url);
  else window.open(r.payment_url,"_blank");}
 try{await load();}
 catch(e){toast("عملیات انجام شد، اما تازه‌سازی اطلاعات نشد؛ "+
  "مینی‌اپ را دوباره باز کنید تا وضعیت تازه را ببینید.",1);}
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
 paySheet((renew?"تمدید: ":"خرید: ")+o.title,o.price,data.methods,
  '<label for="discount">کد تخفیف (اختیاری)</label><div class="row">'+
  '<input id="discount" placeholder="کد تخفیف" style="flex:1">'+
  '<button class="ghost" onclick="quoteDiscount(true)">اعمال تخفیف</button></div>',true);
 payCtx.path="buy";payCtx.body={offer_id:offerId,renew_user_id:renew||""};};
window.chargeWallet=amt=>{
 const amount=amt||Number(digits(($("chargeAmt")||{}).value));
 if(!amt){
  const w=data.wallet||{};
  if(!amount||amount<(w.min_charge||0))
   return invalidField("chargeAmt",
    "حداقل مبلغ شارژ "+fa(w.min_charge)+" تومان است.");
  if(w.max_charge&&amount>w.max_charge)
   return invalidField("chargeAmt",
    "حداکثر مبلغ شارژ "+fa(w.max_charge)+" تومان است.");}
 payCtx={path:"wallet/charge",body:{amount:amount}};
 paySheet("شارژ کیف پول",amount,data.charge_methods);
 payCtx.path="wallet/charge";payCtx.body={amount:amount};};
window.chargePanel=()=>{
 const amount=Number(digits(($("panelAmt")||{}).value));
 const min=(data.panel&&data.panel.card&&
  data.panel.card.min_charge)||0;
 if(!amount||amount<min)
  return invalidField("panelAmt",
   "حداقل مبلغ شارژ کیف پول پنل "+fa(min)+" تومان است.");
 payCtx={path:"panel/charge",body:{amount:amount}};
 paySheet("شارژ کیف پول پنل",amount,data.panel_methods);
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
 catch(e){toast("عملیات انجام شد، اما تازه‌سازی اطلاعات نشد؛ "+
  "مینی‌اپ را دوباره باز کنید تا وضعیت تازه را ببینید.",1);}
 if(after)after();
 busy=false;return true;}
window.chargePanelAmt=amt=>{const i=$("panelAmt");if(i)i.value=amt;chargePanel();};
window.copyPanelInfo=()=>{const p=data.panel&&data.panel.panel;if(!p)return;
 copyText("نام پنل: "+p.username+"\\nآدرس ورود: "+p.login_url+"\\nنام کاربری: "+p.username+"\\nرمز عبور در این کپی نیست؛ هنگام تحویل یا بازنشانی رمز نشان داده می‌شود.");};
window.claimTrial=()=>simple("trial",{});
window.panelTrial=()=>simple("panel/trial",{});
window.createPanel=()=>{
 const amount=(data.panel&&data.panel.min_balance)||0;
 openSheet('<h2 style="margin:0 0 8px">تأیید ساخت پنل</h2>'+
 '<p class="muted">مبلغ <b class="price">'+fa(amount)+
 ' تومان</b> از کیف پول ربات به کیف پول پنل شما منتقل '+
 'می‌شود و پنل ساخته می‌شود. ادامه می‌دهید؟</p>'+
 '<button class="block" onclick="confirmCreatePanel('+
 amount+')">✅ تأیید و ساخت پنل</button><br>'+
 '<button class="ghost block" data-autofocus="1" '+
 'onclick="closeSheet()">انصراف</button>');};
window.confirmCreatePanel=async amount=>{closeSheet();
 await simple("panel/create",{confirm_amount:amount});};
window.redeemGift=()=>{
 const code=(($("giftCode")||{}).value||"").trim();
 if(!code)return invalidField("giftCode","کد هدیه را وارد کنید.");
 return simple("gift",{code:code});};
window.sendTicket=()=>{
 const text=(($("ticketText")||{}).value||"").trim();
 if(text.length<3)
  return invalidField("ticketText","متن تیکت را بنویسید.");
 return simple("ticket",{text:text,
  department:($("ticketDept")||{}).value||""});};
window.transferWallet=()=>{
 const target=digits(($("transferTarget")||{}).value);
 const amount=Number(digits(($("transferAmt")||{}).value));
 if(!target||!amount){toast("شناسه گیرنده و مبلغ را وارد کنید.",1);return;}
 openSheet('<h2 style="margin:0 0 8px">تأیید انتقال موجودی</h2>'+
 '<p class="muted">مبلغ <b class="price">'+fa(amount)+' تومان</b> به شناسه <span dir="ltr">'+
 esc(target)+'</span> منتقل شود؟ این کار برگشت‌پذیر نیست.</p>'+
 '<button class="block" onclick="confirmTransfer(\\''+target+'\\','+amount+')">✅ تأیید انتقال</button>'+
 '<br><button class="ghost block" data-autofocus="1" '+
 'onclick="closeSheet()">انصراف</button>');};
window.confirmTransfer=async(target,amount)=>{closeSheet();
 await simple("wallet/transfer",{target_id:target,amount:amount,confirm:true});};
window.registerIp=id=>simple("sub/register-ip",
 {sub_id:id,password:($("pw-"+id)||{}).value||""});
function ipPassword(id){return ($("pw-"+id)||{}).value||"";}
window.confirmDeleteIp=(id,ip)=>{
 if(!ipPassword(id)){toast("اول رمز ثبت IP را وارد کنید.",1);return;}
 openSheet('<h2 style="margin:0 0 8px">حذف IP ثبت‌شده</h2>'+
 '<p class="muted">IP <span dir="ltr">'+esc(ip)+'</span> حذف شود؟ '+
 'دستگاه آن IP دیگر وصل نمی‌شود.</p>'+
 '<button class="block" onclick="deleteIp(\\''+id+'\\',\\''+esc(ip)+'\\')">✅ بله، حذف کن</button><br>'+
 '<button class="ghost block" data-autofocus="1" '+
 'onclick="closeSheet()">انصراف</button>');};
window.deleteIp=async(id,ip)=>{closeSheet();
 await simple("sub/register-ip",{sub_id:id,
  password:ipPassword(id),ip_action:"delete:"+ip});};
window.confirmReplaceIp=id=>{
 if(!ipPassword(id)){toast("اول رمز ثبت IP را وارد کنید.",1);return;}
 const s=(data.subs||[]).find(x=>x.id===id);
 const oldest=s&&s.registered_ips[0];
 openSheet('<h2 style="margin:0 0 8px">جایگزینی IP</h2>'+
 '<p class="muted">سقف IP پر است. قدیمی‌ترین IP'+
 (oldest?' (<span dir="ltr">'+esc(oldest)+'</span>)':"")+
 ' حذف و IP فعلی شما ثبت شود؟</p>'+
 '<button class="block" onclick="replaceIp(\\''+id+'\\')">✅ بله، جایگزین کن</button><br>'+
 '<button class="ghost block" data-autofocus="1" '+
 'onclick="closeSheet()">انصراف</button>');};
window.replaceIp=async id=>{closeSheet();
 await simple("sub/register-ip",{sub_id:id,
  password:ipPassword(id),ip_action:"replace"});};
window.confirmResetIp=id=>{
 const s=(data.subs||[]).find(x=>x.id===id);
 openSheet('<h2 style="margin:0 0 8px">بازنشانی IP</h2>'+
 '<p class="muted">همهٔ IPهای ثبت‌شدهٔ این اشتراک'+
 (s&&s.registered_ips.length?' ('+esc(s.registered_ips.join("، "))+')':"")+
 ' پاک شود؟</p>'+
 '<button class="block" onclick="resetIp(\\''+id+'\\')">✅ بله، پاک کن</button><br>'+
 '<button class="ghost block" data-autofocus="1" '+
 'onclick="closeSheet()">انصراف</button>');};
window.resetIp=async id=>{closeSheet();
 await simple("sub/reset-ip",{sub_id:id});};
window.autoRenew=(id,on)=>{
 if(!on){simple("sub/auto-renew",{sub_id:id,enabled:false});
  return;}
 const s=(data.subs||[]).find(x=>x.id===id);
 const price=s&&s.auto_renew_price;
 openSheet('<h2 style="margin:0 0 8px">تمدید خودکار</h2>'+
 '<p class="muted">'+(price?
  'نزدیک انقضا، حداکثر مبلغ <b class="price">'+fa(price)+
  ' تومان</b> از کیف پول شما کم و اشتراک با همان پلن '+
  'تمدید می‌شود. اگر قیمت پلن بیشتر شود، تمدید خودکار '+
  'انجام نمی‌شود و به شما اطلاع داده می‌شود.':
  'مبلغ تمدید خودکار این اشتراک مشخص نیست و فعلاً '+
  'نمی‌شود روشنش کرد.')+'</p>'+
 (price?'<button class="block" data-sub="'+esc(id)+'" '+
 'onclick="confirmAutoRenew(this.dataset.sub,'+price+')">✅ تأیید تمدید خودکار</button><br>':'')+
 '<button class="ghost block" data-autofocus="1" '+
 'onclick="closeSheet()">'+
 (price?'انصراف':'بستن')+'</button>');};
window.confirmAutoRenew=async(id,price)=>{closeSheet();
 await simple("sub/auto-renew",{sub_id:id,enabled:true,
  confirm:true,confirm_amount:price||undefined});};
window.resendReceipt=id=>{
 const o=(data.orders||[]).find(x=>x.id===id);
 openSheet('<h2 style="margin:0 0 8px">ارسال رسید جدید</h2>'+
 (o&&o.wallet_amount&&o.external_amount?
  '<p class="muted">👛 از کیف پول: '+fa(o.wallet_amount)+
  ' تومان (دوباره از موجودی شما کم می‌شود) · سهم کارت‌به‌کارت: '+
  fa(o.external_amount)+' تومان</p>':"")+
 '<textarea id="receipt" placeholder="رسید واریزی (متن/شماره پیگیری)…"></textarea>'+
 '<button class="block" onclick="submitResend(\\''+id+'\\')">ارسال</button>'+
 '<br><button class="ghost block" data-autofocus="1" '+
 'onclick="closeSheet()">انصراف</button>');};
window.submitResend=async id=>{
 /* Capture + validate BEFORE closing: closing first meant an
    error toast left the sheet gone and reopening rendered an
    empty textarea -- the typed receipt was lost. Empty/short
    receipts warn here instead of a silent server rejection. */
 const receipt=(($("receipt")||{}).value||"").trim();
 if(receipt.length<4){
  invalidField("receipt",
   "رسید واریزی را وارد کنید (متن/شماره پیگیری).");return;}
 const ok=await simple("orders/resend",{order_id:id,
  receipt_text:receipt});
 if(ok)closeSheet();};
window.addEventListener("error",e=>{if(!data)showError("خطای بارگذاری مینی‌اپ؛ دوباره تلاش کنید.");});
setTimeout(()=>{if(!data)showError("ورود طول کشید؛ اینترنت را بررسی کنید و دوباره تلاش کنید.");},25000);
auth().catch(e=>showError(e.message));
</script></body></html>""".replace("__SCOPE__", scope_json).replace("__LOGO__", default_logo)
