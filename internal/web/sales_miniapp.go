package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/netutil"
	"whiteprivatedns/internal/service"
)

// Telegram mini app for the sales bot: plans, buy/renew, wallet
// (balance, top-up, gift code), referral, tickets and orders — the
// same checkout core the bot uses (sales_shop.go), authenticated by
// Telegram initData HMAC against the bot token.
//
// Routing constraint: the public surface only exposes the webhook
// path (server.go), so the mini app and the online-payment callback
// ride that path with query parameters (?app=miniapp, ?app=api,
// ?pay=callback). Both need an HTTPS domain; in IP mode the bot
// never offers the button and the page/API answer with the plain
// domain-required message instead of a broken shop.

// initData freshness 1h (like the host panel) and one-time use:
// the first request exchanges it for a 1h session token; replaying
// the same initData afterwards is refused.
const miniAppInitDataMaxAge = time.Hour
const miniAppSessionTTL = time.Hour

// miniAppInitDataFutureSkew is how far ahead of this server's
// clock an auth_date may sit and still verify (Telegram/host
// clock drift). The one-time-use tombstone must outlive
// auth_date+maxAge, so its expiry carries this skew too:
// expiring it at exchange+maxAge let a payload signed 300s in
// the future replay for a second session once any other login
// pruned the tombstone (round 51; the host panel already keeps
// its tombstone for maxAge+300).
const miniAppInitDataFutureSkew = 300 * time.Second

type miniAppSession struct {
	UserID    int64 `json:"user_id"`
	ExpiresAt int64 `json:"expires_at"`
	// BotTokenHash binds the session to the bot token that
	// authenticated its initData (round 30): rotating or clearing
	// the bot token revokes every session minted under the old
	// token at once — the buyer reopens the mini app from the new
	// bot and re-authenticates with fresh initData. Only the hash
	// is stored, never the token. Sessions written before this
	// field existed carry "" and are refused the same way (they
	// cannot prove which token minted them), so an upgrade forces
	// one reopen within the session's 1h life.
	BotTokenHash string `json:"bot_token_hash,omitempty"`
}

// miniAppBotTokenHash is the session-binding fingerprint of a bot
// token. Domain-separated from the session/initData hashes so a
// stored value can never be replayed as one of those.
func miniAppBotTokenHash(botToken string) string {
	return miniAppHash("bot-token:" + botToken)
}

type miniAppIdemRecord struct {
	UserID   int64  `json:"user_id"`
	BodyHash string `json:"body_hash"`
	Action   string `json:"action,omitempty"`
	// Financial marks money-moving actions. Their records are
	// evicted last: a flood of cheap actions (accept_rules,
	// ticket replies) must never push a purchase record out of
	// the cap and let its key replay as a second charge.
	Financial bool `json:"financial,omitempty"`
	// Pending marks a reservation stored BEFORE the action ran
	// (round 13): a crash between the money move and the final
	// record leaves this behind, and a retry with the same key
	// is refused instead of executing a second time. It is
	// never evicted early and carries no response yet.
	Pending  bool           `json:"pending,omitempty"`
	Response map[string]any `json:"response,omitempty"`
	At       int64          `json:"at"`
}

// Money-moving mini-app actions; everything else mutating
// (accept_rules, ticket_create, ticket_reply) is "cheap".
var miniAppFinancialActions = map[string]bool{
	"buy": true, "renew": true, "panel_buy": true,
	"panel_charge": true, "panel_trial": true, "topup": true,
	"gift": true, "wallet/transfer": true, "trial": true,
	"sub/auto-renew": true,
}

const (
	// Per-user record caps inside the 24h window: one buyer
	// flooding distinct keys evicts only their own oldest
	// records of the same class.
	miniAppIdemPerUserFinancial = 100
	miniAppIdemPerUserCheap     = 30
	// Cheap records may occupy at most a fifth of the global
	// cap, so financial records always keep the rest.
	miniAppIdemCheapCap = miniAppIdemCap / 5
)

func (rec miniAppIdemRecord) financial() bool {
	if rec.Financial || miniAppFinancialActions[rec.Action] {
		return true
	}
	// Legacy records (before round 10) carry no action; an order
	// id in the response still marks them financial.
	_, hasOrder := rec.Response["order_id"]
	return hasOrder
}

// miniAppIdemSanitized copies a response for storage without the
// sensitive/heavy parts: the full buyer state (subscription
// links, card number, balances — replay attaches fresh state
// instead), the gateway pay_url and the card-payment note. A
// detail_omitted marker lets the replay explain itself.
func miniAppIdemSanitized(resp map[string]any) map[string]any {
	stored := make(map[string]any, len(resp))
	for k, v := range resp {
		switch k {
		case "session_token", "state":
			// never stored
		case "pay_url", "note":
			stored["detail_omitted"] = true
		default:
			stored[k] = v
		}
	}
	return stored
}

// miniAppIdemStore inserts rec under the caps. It runs before
// saveState's prune (sales_bot_runtime.go), keeping the total at
// or under miniAppIdemCap with this eviction order, so the
// prune's plain oldest-first cap never has to fire on records
// stored through here: cheap records go first, a cheap record is
// refused rather than evicting a financial one, and per-user
// floods evict only that user's oldest same-class records.
func miniAppIdemStore(records map[string]miniAppIdemRecord, key string, rec miniAppIdemRecord, now int64) bool {
	rec.Response = miniAppIdemSanitized(rec.Response)
	for k, r := range records {
		if !r.Pending && r.At > 0 && r.At < now-86400 {
			delete(records, k)
			continue
		}
		// Scrub legacy records that still hold state/pay_url
		// (only those; clean records cost no allocation).
		for _, sensitive := range []string{"state", "pay_url", "note", "session_token"} {
			if _, held := r.Response[sensitive]; held {
				r.Response = miniAppIdemSanitized(r.Response)
				records[k] = r
				break
			}
		}
	}
	if _, exists := records[key]; exists {
		records[key] = rec
		return true
	}
	cheap := !rec.financial()
	evictOldest := func(match func(string, miniAppIdemRecord) bool) bool {
		oldestKey, found := "", false
		var oldestAt int64
		for k, r := range records {
			// A pending reservation is never evicted (round 13):
			// dropping it would let its key execute a second time.
			if r.Pending || !match(k, r) {
				continue
			}
			if !found || r.At < oldestAt || (r.At == oldestAt && k < oldestKey) {
				oldestKey, oldestAt, found = k, r.At, true
			}
		}
		if found {
			delete(records, oldestKey)
		}
		return found
	}
	count := func(match func(string, miniAppIdemRecord) bool) int {
		n := 0
		for k, r := range records {
			if match(k, r) {
				n++
			}
		}
		return n
	}
	sameUserClass := func(_ string, r miniAppIdemRecord) bool {
		return r.UserID == rec.UserID && r.financial() != cheap
	}
	perUserCap := miniAppIdemPerUserFinancial
	if cheap {
		perUserCap = miniAppIdemPerUserCheap
	}
	for count(sameUserClass) >= perUserCap {
		if !evictOldest(sameUserClass) {
			break
		}
	}
	isCheap := func(_ string, r miniAppIdemRecord) bool { return !r.financial() }
	if cheap {
		for count(isCheap) >= miniAppIdemCheapCap {
			if !evictOldest(isCheap) {
				break
			}
		}
	}
	for len(records) >= miniAppIdemCap {
		if evictOldest(isCheap) {
			continue
		}
		if cheap {
			// Only financial records remain: refuse to store
			// this cheap one instead of evicting a purchase.
			return false
		}
		if !evictOldest(func(string, miniAppIdemRecord) bool { return true }) {
			break
		}
	}
	records[key] = rec
	return true
}

var miniAppMutatingActions = map[string]bool{
	"buy": true, "renew": true, "panel_buy": true,
	"panel_charge": true, "panel_trial": true, "topup": true,
	"gift": true, "ticket_create": true, "ticket_reply": true,
	"accept_rules": true, "wallet/transfer": true, "trial": true,
	"orders/continue-payment": true, "orders/resend": true,
	"sub/register-ip": true,
	"sub/auto-renew":  true,
}

func miniAppHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type miniAppUser struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	FirstName    string `json:"first_name"`
	LanguageCode string `json:"language_code"`
}

// verifyInitData validates Telegram WebApp initData per the official
// scheme: secret = HMAC_SHA256("WebAppData", botToken), hash =
// HMAC_SHA256(secret, data-check-string of sorted key=value lines).
func verifyInitData(initData, botToken string, now time.Time) (*miniAppUser, error) {
	if initData == "" || botToken == "" {
		return nil, fmt.Errorf("missing init data")
	}
	values, err := url.ParseQuery(initData)
	if err != nil {
		return nil, fmt.Errorf("bad init data")
	}
	hash := values.Get("hash")
	if hash == "" {
		return nil, fmt.Errorf("missing hash")
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		if k != "hash" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+"="+values.Get(k))
	}
	secretMac := hmac.New(sha256.New, []byte("WebAppData"))
	secretMac.Write([]byte(botToken))
	mac := hmac.New(sha256.New, secretMac.Sum(nil))
	mac.Write([]byte(strings.Join(lines, "\n")))
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(strings.ToLower(hash))) {
		return nil, fmt.Errorf("bad hash")
	}
	authDate, err := strconv.ParseInt(values.Get("auth_date"), 10, 64)
	if err != nil || authDate <= 0 ||
		now.Unix()-authDate > int64(miniAppInitDataMaxAge/time.Second) ||
		authDate-now.Unix() > int64(miniAppInitDataFutureSkew/time.Second) {
		return nil, fmt.Errorf("stale init data")
	}
	var user miniAppUser
	// Round 77: a negative id is not a Telegram user (the host
	// panel's isdigit check refuses it too); only a positive
	// id may mint a session.
	if err := json.Unmarshal([]byte(values.Get("user")), &user); err != nil || user.ID <= 0 {
		return nil, fmt.Errorf("bad user")
	}
	return &user, nil
}

// miniAppInitDataKey is the canonical one-time-use key for an
// initData string: Telegram's own hash, which is computed over
// the sorted parameter list, so reordering parameters (or changing
// the hash's case, or appending duplicate parameters that
// verification ignores) cannot mint a fresh key for the same
// signed payload. The old key hashed the raw string, so any of
// those replays exchanged for a second session. The "tg:" prefix
// keeps it apart from legacy raw-string hashes, which are still
// honoured on lookup for payloads consumed before this change.
func miniAppInitDataKey(initData string) string {
	values, err := url.ParseQuery(initData)
	if err == nil {
		if hash := strings.ToLower(strings.TrimSpace(values.Get("hash"))); hash != "" {
			return "tg:" + hash
		}
	}
	return miniAppHash(initData)
}

// miniAppSessionTokenShape reports whether a presented session
// token could be one this server issued (sbRandomHex(24): 48
// lower-case hex chars). Anything else is refused before the
// state load it would otherwise force.
func miniAppSessionTokenShape(token string) bool {
	if len(token) != 48 {
		return false
	}
	for _, c := range token {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Auth-failure rate limiting for the mini app API, one tracker per
// WebServer (master and reseller bots share the source budget).
// It is the portal tracker type with its own scope/instance, so
// mini-app failures never spend the portal's budget or vice versa.
// Kept package-level keyed by server because WebServer has no
// field for it; entries are one small tracker per server.
const miniAppRateScope = "miniapp"

var miniAppAttemptTrackers struct {
	sync.Mutex
	byServer map[*WebServer]*service.PortalAttemptTracker
}

func miniAppAttempts(ws *WebServer) *service.PortalAttemptTracker {
	miniAppAttemptTrackers.Lock()
	defer miniAppAttemptTrackers.Unlock()
	if miniAppAttemptTrackers.byServer == nil {
		miniAppAttemptTrackers.byServer = map[*WebServer]*service.PortalAttemptTracker{}
	}
	tracker, ok := miniAppAttemptTrackers.byServer[ws]
	if !ok {
		tracker = service.NewPortalAttemptTracker()
		miniAppAttemptTrackers.byServer[ws] = tracker
	}
	return tracker
}

// serveMiniAppPage serves the single-file shop page. The panel-wide
// frame denial is lifted for this response only, and only for
// Telegram's own web client; the page itself carries no data —
// everything loads through the initData-authenticated API.
func (ws *WebServer) serveMiniAppPage(w http.ResponseWriter, r *http.Request) {
	if ws.salesPublicOrigin() == "" {
		miniAppDomainRequired(w)
		return
	}
	w.Header().Del("X-Frame-Options")
	w.Header().Set("Content-Security-Policy",
		"default-src 'self'; script-src 'self' 'unsafe-inline' https://telegram.org; "+
			"style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "+
			"object-src 'none'; base-uri 'self'; form-action 'self'; "+
			"frame-ancestors https://web.telegram.org https://*.telegram.org")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(miniAppHTML))
}

func miniAppDomainRequired(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte("<!DOCTYPE html><html lang=\"fa\" dir=\"rtl\"><meta charset=\"utf-8\">" +
		"<body style=\"font-family:sans-serif;background:#0b0b0f;color:#eee;padding:24px\">" +
		"<p>" + shopNoDomainFA + "</p><p dir=\"ltr\">" + shopNoDomainEN + "</p></body></html>"))
}

type miniAppRequest struct {
	InitData       string `json:"init_data"`
	SessionToken   string `json:"session_token"`
	IdempotencyKey string `json:"idempotency_key"`
	ExpectedPrice  *int64 `json:"expected_price"`
	Action         string `json:"action"`
	PlanID         string `json:"plan_id"`
	ProductID      string `json:"product_id"` // panel product choice (panel_buy)
	ClientID       string `json:"client_id"`
	CouponCode     string `json:"coupon_code"`
	PayMethod      string `json:"pay_method"` // wallet|online|card|wallet_online|wallet_card (split, buy/renew/panel_buy only)
	GatewayID      string `json:"online_id"`
	Amount         int64  `json:"amount"`
	Receipt        string `json:"receipt"`
	// ExpectedWalletShare is the split wallet share the page
	// quoted; when present, a balance that no longer yields
	// exactly that share refuses the order instead of silently
	// changing the external amount on the receipt/gateway.
	ExpectedWalletShare *int64 `json:"expected_wallet_share"`
	Text                string `json:"text"`
	TicketID            int64  `json:"ticket_id"`
	OrderID             string `json:"order_id"`
	TargetID            int64  `json:"target_id"`
	Confirm             bool   `json:"confirm"`
	ConfirmAmount       int64  `json:"confirm_amount"`
	Enabled             *bool  `json:"enabled"`
	Secret              string `json:"secret"`
	IPAction            string `json:"ip_action"`
}

// saveMiniAppExchangeState persists a freshly issued mini-app
// session (seen initData key + session + buyer record). A var so
// tests can inject the save failure the handler must surface.
var saveMiniAppExchangeState = func(rt *salesBotRuntime) error {
	return rt.saveState()
}

// handleMiniAppAPI is the mini app's JSON API. Caller (the webhook
// handler) holds salesBotMu, so every action is serialised with bot
// updates and money moves stay atomic.
func (ws *WebServer) handleMiniAppAPI(w http.ResponseWriter, r *http.Request) {
	var capturedStatus int
	var captured map[string]any
	writeJSON := func(status int, payload map[string]any) {
		capturedStatus, captured = status, payload
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(payload)
	}
	if ws.salesPublicOrigin() == "" {
		writeJSON(http.StatusServiceUnavailable, map[string]any{
			"ok": false, "error": "https_required",
			"message_fa": shopNoDomainFA, "message_en": shopNoDomainEN,
		})
		return
	}
	rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeJSON(http.StatusBadRequest, map[string]any{"ok": false, "error": "bad_request"})
		return
	}
	var req miniAppRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeJSON(http.StatusBadRequest, map[string]any{"ok": false, "error": "bad_request"})
		return
	}
	// Flood guard (round 11): authentication is decided before
	// the runtime/state load wherever the credential allows it,
	// failures are rate-limited per source+credential, and state
	// is saved only when something actually changed — the old
	// shape loaded the whole bot state and deferred a full save
	// for every request, valid or not, so unauthenticated floods
	// forced a state read+write per hit under salesBotMu.
	now := time.Now()
	clientIP := netutil.ClientIP(r)
	credKey := req.SessionToken
	if credKey == "" {
		credKey = miniAppInitDataKey(req.InitData)
	}
	attempts := miniAppAttempts(ws)
	if attempts.Blocked(clientIP, credKey, miniAppRateScope) {
		w.Header().Set("Retry-After", portalRetryAfterSeconds())
		writeJSON(http.StatusTooManyRequests, map[string]any{
			"ok": false, "error": "rate_limited",
			"message_fa": "تلاش‌های ناموفق زیاد شده؛ کمی بعد دوباره از داخل ربات باز کنید.",
			"message_en": "Too many failed attempts; reopen from inside the bot shortly.",
		})
		return
	}
	bot := ws.loadSalesBot()
	if !bot.Enabled || bot.Token == "" {
		writeJSON(http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "bot_off"})
		return
	}
	authFail := func(code string) {
		attempts.RecordFailure(clientIP, credKey, miniAppRateScope)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "error": code,
			"message_fa": "نشست منقضی شده؛ مینی‌اپ را ببندید و از داخل ربات دوباره باز کنید.",
			"message_en": "Session expired; close the mini app and reopen it from inside the bot."})
	}
	// Without a plausible session token the initData HMAC is
	// verified first: an invalid payload never touches state.
	// A plausible session token still needs the state lookup;
	// its failures are capped by the rate limit above.
	sessionShape := miniAppSessionTokenShape(req.SessionToken)
	var preUser *miniAppUser
	if !sessionShape {
		user, err := verifyInitData(req.InitData, bot.Token, now)
		if err != nil {
			authFail("bad_init_data")
			return
		}
		preUser = user
	}
	rt := ws.newSalesBotRuntime(r.Context(), bot)
	if rt.state.loadErr != nil {
		writeJSON(http.StatusInternalServerError, map[string]any{"ok": false, "error": "state_unavailable"})
		return
	}
	// No deferred save: the exchange below, mutating actions
	// (through the idempotency record) and explicit saves in the
	// action handlers persist what changed; reads (me,
	// coupon_check) and refusals write nothing.
	// Auth: a session token from a previous exchange, or fresh
	// one-time initData (<=1h old, never seen before) exchanged
	// for a session token returned in the response.
	var tgUser *miniAppUser
	issuedSession := ""
	if sessionShape {
		// The session is honoured only under the SAME bot token
		// that minted it (round 30): after a token rotation the
		// old session falls through to the initData exchange
		// below, which verifies against the NEW token — old-bot
		// initData fails there, new-bot initData re-authenticates
		// and mints a fresh session.
		if sess, ok := rt.state.MiniAppSessions[miniAppHash(req.SessionToken)]; ok &&
			sess.ExpiresAt > now.Unix() &&
			sess.BotTokenHash == miniAppBotTokenHash(bot.Token) {
			tgUser = &miniAppUser{ID: sess.UserID}
		}
	}
	if tgUser == nil {
		user := preUser
		if user == nil {
			// Session token was plausible but unknown/expired:
			// fall back to initData if the page sent one.
			verified, err := verifyInitData(req.InitData, bot.Token, now)
			if err != nil {
				authFail("bad_init_data")
				return
			}
			user = verified
		}
		initKey := miniAppInitDataKey(req.InitData)
		_, seenCanonical := rt.state.MiniAppInitSeen[initKey]
		_, seenLegacy := rt.state.MiniAppInitSeen[miniAppHash(req.InitData)]
		if seenCanonical || seenLegacy {
			authFail("init_data_replayed")
			return
		}
		if rt.state.MiniAppInitSeen == nil {
			rt.state.MiniAppInitSeen = map[string]int64{}
		}
		if rt.state.MiniAppSessions == nil {
			rt.state.MiniAppSessions = map[string]miniAppSession{}
		}
		// Prune expired auth records.
		for k, exp := range rt.state.MiniAppInitSeen {
			if exp <= now.Unix() {
				delete(rt.state.MiniAppInitSeen, k)
			}
		}
		for k, sess := range rt.state.MiniAppSessions {
			// Expired, or minted under a rotated-away bot token
			// (round 30): both are dead, prune them here so the
			// stored set only ever holds live sessions.
			if sess.ExpiresAt <= now.Unix() ||
				sess.BotTokenHash != miniAppBotTokenHash(bot.Token) {
				delete(rt.state.MiniAppSessions, k)
			}
		}
		// Round 60: cap sessions per buyer and globally (oldest
		// first) so repeated exchanges cannot bloat state.
		for {
			mine, oldestKey, oldestExp := 0, "", int64(0)
			for k, sess := range rt.state.MiniAppSessions {
				if sess.UserID == user.ID {
					mine++
					if oldestKey == "" || sess.ExpiresAt < oldestExp {
						oldestKey, oldestExp = k, sess.ExpiresAt
					}
				}
			}
			if mine < 4 || oldestKey == "" {
				break
			}
			delete(rt.state.MiniAppSessions, oldestKey)
		}
		for len(rt.state.MiniAppSessions) >= 4096 {
			oldestKey, oldestExp := "", int64(0)
			for k, sess := range rt.state.MiniAppSessions {
				if oldestKey == "" || sess.ExpiresAt < oldestExp {
					oldestKey, oldestExp = k, sess.ExpiresAt
				}
			}
			if oldestKey == "" {
				break
			}
			delete(rt.state.MiniAppSessions, oldestKey)
		}
		if len(rt.state.MiniAppInitSeen) >= 8192 {
			// Round 61: never evict an unexpired tombstone --
			// that reopened replay of a leaked initData still
			// inside its validity window. Expired entries were
			// pruned above; a full live set fails closed.
			authFail("init_data_replayed")
			return
		}
		rt.state.MiniAppInitSeen[initKey] = now.Unix() +
			int64((miniAppInitDataMaxAge+miniAppInitDataFutureSkew)/time.Second)
		issuedSession = sbRandomHex(24)
		rt.state.MiniAppSessions[miniAppHash(issuedSession)] = miniAppSession{
			UserID: user.ID, ExpiresAt: now.Unix() + int64(miniAppSessionTTL/time.Second),
			BotTokenHash: miniAppBotTokenHash(bot.Token),
		}
		tgUser = user
	}
	shim := tgUserShim(tgUser)
	u := rt.user(&shim)
	if issuedSession != "" {
		// Persist the exchange (seen-key, session) together with
		// the buyer record rt.user just created/updated, so a
		// read-only first request still leaves both behind.
		// Round 79: a failed save must not hand out a session
		// token (or burn the one-time initData) that was never
		// stored -- the next request would reject it as unknown
		// while this one claimed success. Fail honestly and let
		// the buyer reopen from the bot.
		if err := saveMiniAppExchangeState(rt); err != nil {
			writeJSON(http.StatusServiceUnavailable, map[string]any{
				"ok": false, "error": "state_unavailable",
				"message_fa": "ثبت نشست ممکن نشد؛ کمی بعد مینی‌اپ را از داخل ربات دوباره باز کنید.",
				"message_en": "The session could not be saved; reopen the mini app from inside the bot shortly.",
			})
			return
		}
	}
	attempts.RecordSuccess(clientIP, credKey, miniAppRateScope)
	lang := u.Lang
	if rt.isBlocked(u.ID) && !rt.isAdmin(u.ID) {
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "error": "blocked"})
		return
	}
	fail := func(code string) {
		message := ipRegisterErrText(lang, code)
		if message == "" {
			message = checkoutErrText(lang, code)
		}
		payload := map[string]any{
			"ok": false, "error": code,
			"message": message,
		}
		if issuedSession != "" {
			payload["session_token"] = issuedSession
		}
		writeJSON(http.StatusOK, payload)
	}
	// Idempotency: mandatory for mutating actions, bound to the
	// exact body. Same key+body replays the stored response (with
	// fresh state); same key, different body is a conflict.
	// Round 13: the record is RESERVED (pending) and persisted
	// before the action runs — the old shape stored it after, so
	// a crash between the money move and the record let a retry
	// execute twice — and a resolvable failure (wallet_low,
	// price_changed, coupon, …) is not cached, so fixing the
	// cause and retrying with the same key executes instead of
	// replaying the failure forever.
	mutating := miniAppMutatingActions[req.Action]
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	bodyHash := ""
	storeKey := ""
	if mutating {
		if idemKey == "" || len(idemKey) > 128 {
			fail("idempotency_key_required")
			return
		}
		var bindReq miniAppRequest
		_ = json.Unmarshal(rawBody, &bindReq)
		bindReq.InitData, bindReq.SessionToken = "", ""
		bindRaw, _ := json.Marshal(bindReq)
		bodyHash = miniAppHash(string(bindRaw))
		storeKey = strconv.FormatInt(u.ID, 10) + "|" + idemKey
		if rec, seen := rt.state.MiniAppIdem[storeKey]; seen {
			if rec.BodyHash != bodyHash {
				writeJSON(http.StatusConflict, map[string]any{"ok": false, "error": "idempotency_conflict",
					"message": shopText(lang, "این درخواست قبلاً با مشخصات دیگری ثبت شده است.", "This request was already recorded with different details.")})
				return
			}
			if rec.Pending {
				// A previous attempt reserved this key and never
				// pinned its outcome (crash mid-action): the money
				// may already have moved, so refuse rather than
				// execute a second time.
				writeJSON(http.StatusConflict, map[string]any{"ok": false, "error": "idempotency_pending",
					"message": shopText(lang, "این درخواست قبلاً ثبت شده و نتیجه‌اش مشخص نیست؛ وضعیت سفارش‌ها را بررسی کنید و اگر لازم بود با پشتیبانی در تماس باشید.", "This request was already recorded and its outcome is unknown; check your orders and contact support if needed.")})
				return
			}
			// Stored responses carry no state/pay_url/note;
			// legacy ones are scrubbed here and that scrub is
			// persisted (a clean replay writes nothing).
			// Replay always attaches FRESH state.
			scrubbed := miniAppIdemSanitized(rec.Response)
			heldSensitive := false
			for _, sensitive := range []string{"state", "pay_url", "note", "session_token"} {
				if _, held := rec.Response[sensitive]; held {
					heldSensitive = true
				}
			}
			rec.Response = scrubbed
			rt.state.MiniAppIdem[storeKey] = rec
			if heldSensitive {
				rt.saveState()
			}
			payload := map[string]any{}
			for k, v := range rec.Response {
				payload[k] = v
			}
			omitted := payload["detail_omitted"] == true
			delete(payload, "detail_omitted")
			payload["replayed"] = true
			payload["state"] = rt.miniAppState(u)
			if omitted && payload["message"] == nil {
				payload["message"] = shopText(lang,
					"این سفارش قبلاً ثبت شده است؛ وضعیتش را در بخش سفارش‌ها ببینید و اگر پرداخت آنلاین نیمه‌مانده، از پشتیبانی کمک بگیرید.",
					"This order was already recorded; check its status under Orders, and contact support if an online payment was left unfinished.")
			}
			if issuedSession != "" {
				payload["session_token"] = issuedSession
			}
			writeJSON(http.StatusOK, payload)
			return
		}
	}
	// Attach the issued session to whatever response follows.
	origWriteJSON := writeJSON
	writeJSON = func(status int, payload map[string]any) {
		if issuedSession != "" {
			if _, ok := payload["session_token"]; !ok {
				payload["session_token"] = issuedSession
			}
		}
		origWriteJSON(status, payload)
	}
	// Rules gate, same as the bot: nothing sells before acceptance.
	// It runs before the reservation: a rules refusal is not an
	// executed action and must not consume the key.
	if !rt.rulesAccepted(u) && req.Action != "accept_rules" && req.Action != "me" {
		writeJSON(http.StatusOK, map[string]any{
			"ok": false, "error": "rules_required",
			"rules_fa": rt.rulesFA(), "rules_en": rt.rulesEN(),
		})
		return
	}
	if mutating {
		// Reserve pending BEFORE the action (and before any money
		// moves), persisted in the same state blob the action's
		// own saves commit: crash-atomic. If the reservation
		// cannot be stored, the action does not run at all.
		if rt.state.MiniAppIdem == nil {
			rt.state.MiniAppIdem = map[string]miniAppIdemRecord{}
		}
		stored := miniAppIdemStore(rt.state.MiniAppIdem, storeKey, miniAppIdemRecord{
			UserID: u.ID, BodyHash: bodyHash, Action: req.Action,
			Financial: miniAppFinancialActions[req.Action],
			Pending:   true, At: now.Unix(),
		}, now.Unix())
		if !stored {
			writeJSON(http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "idempotency_store_full",
				"message": shopText(lang, "در حال حاضر ثبت درخواست ممکن نیست؛ کمی بعد دوباره تلاش کنید.", "The request cannot be recorded right now; try again shortly.")})
			return
		}
		if err := rt.saveState(); err != nil {
			delete(rt.state.MiniAppIdem, storeKey)
			writeJSON(http.StatusInternalServerError, map[string]any{"ok": false, "error": "state_unavailable"})
			return
		}
		defer func() {
			if captured == nil || capturedStatus != http.StatusOK {
				// No pinned outcome: the pending reservation
				// stays and blocks a double-executing retry.
				return
			}
			executed := captured["ok"] == true
			if _, hasOrder := captured["order_id"]; hasOrder {
				// An order exists (e.g. settle_failed queued for
				// the admin): money may have moved, so this
				// outcome is pinned exactly like a success.
				executed = true
			}
			if !executed {
				// Resolvable failure (wallet_low, price_changed,
				// coupon, duplicate, …): nothing executed, so
				// drop the reservation — fixing the cause and
				// retrying with the same key must run, not
				// replay the failure. If the drop cannot be
				// persisted the pending record remains (safe
				// side: a retry is refused, never doubled).
				delete(rt.state.MiniAppIdem, storeKey)
				rt.saveState()
				return
			}
			miniAppIdemStore(rt.state.MiniAppIdem, storeKey, miniAppIdemRecord{
				UserID: u.ID, BodyHash: bodyHash, Action: req.Action,
				Financial: miniAppFinancialActions[req.Action],
				Response:  miniAppIdemSanitized(captured), At: now.Unix(),
			}, now.Unix())
			rt.saveState()
		}()
	}

	switch req.Action {
	case "accept_rules":
		u.RulesAcceptedAt = rt.now
		u.RulesVersion = rt.rulesVersion()
		rt.saveState()
		writeJSON(http.StatusOK, map[string]any{"ok": true, "state": rt.miniAppState(u)})
	case "me":
		writeJSON(http.StatusOK, map[string]any{"ok": true, "state": rt.miniAppState(u)})
	case "coupon_check":
		if strings.TrimSpace(req.CouponCode) == "" {
			// An empty code used to quote the campaign price and
			// read as "code valid" on the page.
			writeJSON(http.StatusOK, map[string]any{"ok": false, "error": "coupon_empty",
				"message": shopText(lang, "اول کد تخفیف را وارد کنید.", "Enter a discount code first.")})
			return
		}
		if req.ProductID != "" {
			// Panel coupon check (round 84): quote the panel
			// product exactly as panel_buy charges it, PAYG
			// floor included. Round 85: only where panel
			// sales are actually on — a reseller bot (never
			// sells panels) or sell_mode=dns must not quote
			// the master panel catalogue.
			if !ws.panelSellEnabled() {
				fail("plan_unavailable")
				return
			}
			product, ok := ws.panelProductByID(req.ProductID)
			if !ok {
				fail("plan_unavailable")
				return
			}
			list := panelProductEffectivePrice(product)
			if product.BillingMode != database.BillingManual {
				list = ws.loadPaygSettings().PanelMinBalance
			}
			quote, reason := rt.quotePanel(u.ID, product, list, req.CouponCode)
			if reason != "" {
				fail("coupon:" + reason)
				return
			}
			writeJSON(http.StatusOK, map[string]any{
				"ok": true, "discount": quote.Discount, "due": quote.Due,
				"coupon_discount": quote.CouponDiscount,
				"extra_discount":  quote.ExtraDiscount,
				"extra_percent":   quote.ExtraPercent,
				"list_price":      list,
			})
			return
		}
		plan, ok := rt.planByID(req.PlanID)
		if !ok {
			fail("plan_unavailable")
			return
		}
		// The one quote createPlanOrder charges from: coupon, then
		// campaign + first-buy on the remainder. Quoting only the
		// coupon here made the page send an expected_price the
		// charge never matched (price_changed loop) whenever a
		// campaign/first-buy discount was active.
		quote, reason := rt.quotePlan(u.ID, plan.Price, req.CouponCode)
		if reason != "" {
			fail("coupon:" + reason)
			return
		}
		writeJSON(http.StatusOK, map[string]any{
			"ok": true, "discount": quote.Discount, "due": quote.Due,
			"coupon_discount": quote.CouponDiscount,
			"extra_discount":  quote.ExtraDiscount,
			"extra_percent":   quote.ExtraPercent,
		})
	case "buy", "renew":
		plan, ok := rt.planByID(req.PlanID)
		if !ok {
			fail("plan_unavailable")
			return
		}
		// Same quote as coupon_check and as the charge inside
		// createPlanOrder (salesBotMu serialises all three), so
		// expected_price / expected_wallet_share compare against
		// the amount actually charged — campaign and first-buy
		// included, not the coupon alone.
		quote, reason := rt.quotePlan(u.ID, plan.Price, req.CouponCode)
		if reason != "" {
			fail("coupon:" + reason)
			return
		}
		if req.ExpectedPrice != nil && quote.Due != *req.ExpectedPrice {
			writeJSON(http.StatusOK, map[string]any{
				"ok": false, "error": "price_changed",
				"message": checkoutErrText(lang, "price_changed"),
				"due":     quote.Due, "state": rt.miniAppState(u),
			})
			return
		}
		kind := "new"
		if req.Action == "renew" {
			kind = "renewal"
		}
		if isSplitPayMethod(req.PayMethod) && req.ExpectedWalletShare != nil &&
			splitWalletShare(u.WalletBalance, quote.Due) != *req.ExpectedWalletShare {
			fail("balance_changed")
			return
		}
		order, payURL, note, err := rt.createPlanOrder(u, kind, plan, req.ClientID,
			req.CouponCode, req.PayMethod, req.GatewayID, req.Receipt)
		rt.miniAppOrderResult(writeJSON, lang, order, payURL, note, err)
	case "panel_buy", "panel_charge", "panel_trial":
		// Master bot only: createPanelOrder refuses reseller scope
		// and sell_mode=dns. Panel buy may split wallet+external;
		// charging the panel wallet may not (same rule as top-up).
		kind := map[string]string{
			"panel_buy": "panel", "panel_charge": "panel_wallet",
			"panel_trial": "panel_trial",
		}[req.Action]
		amount := req.Amount
		if kind == "panel" {
			product, ok := ws.panelProductByID(req.ProductID)
			if !ok {
				fail("plan_unavailable")
				return
			}
			if product.BillingMode == database.BillingManual {
				// Fixed price; a stale page quoting another
				// amount refreshes instead of charging wrong.
				if amount != 0 && amount != panelProductEffectivePrice(product) {
					writeJSON(http.StatusOK, map[string]any{
						"ok": false, "error": "price_changed",
						"message": checkoutErrText(lang, "price_changed"),
						"due":     panelProductEffectivePrice(product), "state": rt.miniAppState(u),
					})
					return
				}
				amount = panelProductEffectivePrice(product)
			} else if min := ws.loadPaygSettings().PanelMinBalance; amount == 0 {
				amount = min // unspecified: the displayed minimum
			} else if amount < min {
				writeJSON(http.StatusOK, map[string]any{
					"ok": false, "error": "price_changed",
					"message": checkoutErrText(lang, "price_changed"),
					"due":     min, "state": rt.miniAppState(u),
				})
				return
			}
		}
		if kind == "panel_wallet" {
			if min := ws.loadPaygSettings().MinCharge; amount > 0 && amount < min {
				writeJSON(http.StatusOK, map[string]any{
					"ok": false, "error": "price_changed",
					"message": checkoutErrText(lang, "price_changed"),
					"due":     min, "state": rt.miniAppState(u),
				})
				return
			}
		}
		dueAmount := amount
		if kind == "panel" {
			if product, ok := ws.panelProductByID(req.ProductID); ok {
				if q, reason := rt.quotePanel(u.ID, product, amount, req.CouponCode); reason == "" {
					dueAmount = q.Due
				}
			}
		}
		if kind == "panel" && isSplitPayMethod(req.PayMethod) &&
			req.ExpectedWalletShare != nil &&
			splitWalletShare(u.WalletBalance, dueAmount) != *req.ExpectedWalletShare {
			fail("balance_changed")
			return
		}
		order, payURL, note, err := rt.createPanelOrderProductCoupon(u, kind, req.ProductID, amount,
			req.PayMethod, req.GatewayID, req.Receipt, req.CouponCode)
		rt.miniAppOrderResult(writeJSON, lang, order, payURL, note, err)
	case "topup":
		if lo, hi := rt.topupLimits(); req.Amount < lo || req.Amount > hi {
			writeJSON(http.StatusOK, map[string]any{
				"ok": false, "error": "amount_invalid",
				"message": rt.topupAmountText(lang), "state": rt.miniAppState(u),
			})
			return
		}
		order, payURL, note, err := rt.createTopupOrder(u, req.Amount,
			req.PayMethod, req.GatewayID, req.Receipt)
		rt.miniAppOrderResult(writeJSON, lang, order, payURL, note, err)
	case "gift":
		if !rt.walletEnabled() {
			fail("plan_unavailable")
			return
		}
		amount, reason := rt.redeemGift(u, req.CouponCode)
		if reason != "" {
			if reason == "is_discount" {
				writeJSON(http.StatusOK, map[string]any{"ok": false, "error": "is_discount",
					"message": shopText(lang, "این کد تخفیف است؛ هنگام خرید واردش کنید.",
						"This is a discount code; enter it at checkout.")})
				return
			}
			fail("coupon:" + reason)
			return
		}
		writeJSON(http.StatusOK, map[string]any{
			"ok": true, "amount": amount, "balance": u.WalletBalance,
			"state": rt.miniAppState(u),
		})
	case "ticket_create":
		if !rt.featureOn("tickets") && !rt.featureOn("support") {
			fail("plan_unavailable")
			return
		}
		text := strings.TrimSpace(req.Text)
		if text == "" {
			fail("receipt_required")
			return
		}
		t, err := rt.createTicketDeptErr(u, sbTruncateRunes(text, 2000), "")
		if err != nil {
			if errors.Is(err, errTicketOpenLimit) {
				fail("ticket_open_limit")
			} else {
				fail("plan_unavailable")
			}
			return
		}
		writeJSON(http.StatusOK, map[string]any{"ok": true, "ticket_id": t.ID, "state": rt.miniAppState(u)})
	case "ticket_reply":
		if !rt.featureOn("tickets") && !rt.featureOn("support") {
			fail("plan_unavailable")
			return
		}
		t, ok := rt.state.Tickets[strconv.FormatInt(req.TicketID, 10)]
		text := strings.TrimSpace(req.Text)
		if !ok || t.TelegramUserID != u.ID || t.Status == "closed" || text == "" {
			fail("plan_unavailable")
			return
		}
		if err := appendTicketMessage(t, "buyer", sbTruncateRunes(text, 2000), rt.now); err != nil {
			fail("ticket_message_limit")
			return
		}
		t.Status = "open"
		rt.saveState()
		ws.emitPublicEvent("ticket.replied", map[string]any{"id": t.ID, "telegram_user_id": t.TelegramUserID, "from": "buyer"})
		rt.notifyAdminTicket(t)
		writeJSON(http.StatusOK, map[string]any{"ok": true, "state": rt.miniAppState(u)})
	case "wallet/transfer":
		if !req.Confirm {
			fail("confirm_required")
			return
		}
		if code := rt.transferWalletBalance(u, req.TargetID, req.Amount); code != "" {
			fail(code)
			return
		}
		writeJSON(http.StatusOK, map[string]any{"ok": true, "balance": u.WalletBalance, "state": rt.miniAppState(u)})
	case "trial":
		if !rt.cfg.TrialEnabled || !rt.featureOn("trial") || !rt.ws.dnsSellEnabled() {
			fail("trial_disabled")
			return
		}
		if _, claimed := rt.state.TrialClaims[strconv.FormatInt(u.ID, 10)]; claimed {
			fail("trial_used")
			return
		}
		if rt.joinGateBlocksOrder(u.ID) {
			fail("join_required")
			return
		}
		shim := tgUserShim(tgUser)
		rt.finishTrial(u.ID, lang, &shim)
		if _, claimed := rt.state.TrialClaims[strconv.FormatInt(u.ID, 10)]; !claimed {
			fail("plan_unavailable")
			return
		}
		writeJSON(http.StatusOK, map[string]any{"ok": true, "state": rt.miniAppState(u)})
	case "orders/continue-payment":
		order, payURL, code := rt.continuePaymentOrder(u, req.OrderID, req.GatewayID)
		if code != "" {
			fail(code)
			return
		}
		writeJSON(http.StatusOK, map[string]any{
			"ok": true, "order_id": order.ID, "pay_url": payURL,
			"message": shopText(lang, "فقط آخرین لینک پرداخت را پرداخت کنید.", "Pay only the latest payment link."),
			"state":   rt.miniAppState(u),
		})
	case "orders/resend":
		if code := rt.resendReceiptMini(u, req.OrderID, req.Receipt); code != "" {
			fail(code)
			return
		}
		writeJSON(http.StatusOK, map[string]any{"ok": true, "order_id": req.OrderID, "state": rt.miniAppState(u)})
	case "sub/register-ip":
		// No buyer delete/reset-IP action exists any more: a legacy
		// ip_action=delete/reset/replace is refused plainly instead
		// of silently registering (or clearing) anything. A new IP
		// registers and replaces the oldest at the device cap.
		if req.IPAction != "" && req.IPAction != "register" {
			fail("ip_action_unsupported")
			return
		}
		code, replaced, already := rt.registerSubIP(u, req.ClientID, req.Secret, netutil.ClientIP(r))
		if code != "" {
			fail(code)
			return
		}
		if replaced == nil {
			replaced = []string{}
		}
		writeJSON(http.StatusOK, map[string]any{
			"ok": true, "state": rt.miniAppState(u),
			"message":       ipRegisterNotice(lang, replaced, already),
			"message_fa":    ipRegisterNotice("fa", replaced, already),
			"message_en":    ipRegisterNotice("en", replaced, already),
			"ip_replaced":   len(replaced) > 0,
			"already_bound": already,
		})
	case "sub/auto-renew":
		enable := req.Enabled != nil && *req.Enabled
		if code := rt.setAutoRenew(u, req.ClientID, enable, req.ConfirmAmount); code != "" {
			fail(code)
			return
		}
		writeJSON(http.StatusOK, map[string]any{"ok": true, "state": rt.miniAppState(u)})
	default:
		if req.Action == "sub/reset-ip" {
			fail("ip_action_unsupported")
			return
		}
		writeJSON(http.StatusBadRequest, map[string]any{"ok": false, "error": "unknown_action"})
	}
}

func tgUserShim(u *miniAppUser) tgUser {
	return tgUser{ID: u.ID, Username: u.Username, FirstName: u.FirstName, LanguageCode: u.LanguageCode}
}

func (rt *salesBotRuntime) miniAppOrderResult(
	writeJSON func(int, map[string]any), lang string,
	order *salesBotOrder, payURL, note string, err error) {
	if order == nil {
		// Round 31: create*Order may fail before an order exists
		// (panel/topup/plan alike). Never dereference it for the
		// error payload — answer a clean failure, no panic, and
		// never a false success when err is nil either.
		code := "settle_failed"
		if ce, ok := err.(*checkoutError); ok {
			code = ce.code
		}
		writeJSON(http.StatusOK, map[string]any{
			"ok": false, "error": code,
			"message": checkoutErrText(lang, code),
		})
		return
	}
	if err != nil {
		if ce, ok := err.(*checkoutError); ok {
			writeJSON(http.StatusOK, map[string]any{
				"ok": false, "error": ce.code, "message": checkoutErrText(lang, ce.code),
			})
			return
		}
		if order == nil || (isPanelOrderKind(order.Kind) && order.Status != "approved") {
			// A panel settle failure is not a success: the panel
			// was not created/charged, say so plainly.
			writeJSON(http.StatusOK, map[string]any{
				"ok": false, "error": "settle_failed", "order_id": order.ID,
				"message": shopText(lang,
					"فعال‌سازی پنل انجام نشد؛ مبلغی از دست نرفته و سفارش برای بررسی مدیریت ثبت شده است.",
					"Panel activation failed; no money was lost and the order is queued for admin review."),
			})
			return
		}
		// Paid, provisioning handed to the admin queue.
		writeJSON(http.StatusOK, map[string]any{
			"ok": true, "order_id": order.ID, "status": order.Status,
			"message": shopText(lang,
				"پرداخت ثبت شد؛ اشتراک در حال آماده‌سازی است و در ربات ارسال می‌شود.",
				"Payment recorded; your subscription is being prepared and will arrive in the bot."),
		})
		return
	}
	payload := map[string]any{
		"ok": true, "order_id": order.ID, "status": order.Status,
		"price": order.Price, "wallet_used": order.WalletUsed,
		"external_due": orderExternalDue(order),
		"state":        rt.miniAppState(rt.walletUser(order.TelegramUserID)),
	}
	if payURL != "" {
		payload["pay_url"] = payURL
	}
	if note != "" {
		// Plain text for the page (the bot keeps the <code> card).
		payload["note"] = sbScrubBuyerText(html.UnescapeString(strings.NewReplacer(
			"<code>", "", "</code>", "").Replace(note)))
	}
	writeJSON(http.StatusOK, payload)
}

// miniAppServers is the buyer-facing server status: a single
// any_online boolean (سرورها: آنلاین/آفلاین), never counts, names,
// addresses or node jargon.
//
// The count is over ENABLED logical nodes in the seller's scope
// (reseller: its allowed nodes; master: master-owned gateways'
// nodes), and a node is online only when it can really serve:
// gateway enabled and — for an external node — approved, fresh
// heartbeat and reporting "serving". A degraded/error node, a
// stale heartbeat, a legacy empty status, or a gateway whose
// logical nodes are all disabled must not read "online" to buyers
// (the old gateway-level count did all four).
func (rt *salesBotRuntime) miniAppServers() map[string]any {
	anyOnline := false
	if rt.ws.db != nil {
		allowed := map[string]bool{}
		scoped := rt.ws.salesScope != ""
		gateways, _ := rt.ws.db.ListGateways()
		byID := map[string]int{}
		for i := range gateways {
			byID[gateways[i].ID] = i
		}
		nodes, _ := rt.ws.db.ListLogicalNodes("")
		if scoped {
			if reseller, err := rt.ws.db.GetReseller(rt.ws.salesScope); err == nil && reseller != nil {
				for _, id := range allowedNodeIDsFrom(reseller, nodes, gateways) {
					allowed[id] = true
				}
			}
		}
		now := time.Now().Unix()
		for i := range nodes {
			n := &nodes[i]
			if !n.Enabled {
				continue
			}
			if scoped && !allowed[n.ID] {
				continue
			}
			gi, ok := byID[n.GatewayID]
			if !ok {
				continue
			}
			g := &gateways[gi]
			if !scoped && g.OwnerResellerID != "" {
				continue // a reseller's node never serves master buyers
			}
			if !g.Enabled {
				continue
			}
			if isInternalGateway(g) {
				if rt.ws.defaultEngine == nil || rt.ws.defaultNodeRunning() {
					anyOnline = true
				}
				continue
			}
			if g.ApprovalStatus == "approved" &&
				g.LastHeartbeatAt > 0 && now-g.LastHeartbeatAt <= nodeOnlineWindowSeconds &&
				g.LastReportedStatus == "serving" {
				anyOnline = true
			}
		}
	}
	return map[string]any{"any_online": anyOnline}
}

// miniAppState is everything the page renders. No other buyers'
// data; subscription link + registration secret only for the
// owner's own subs.
func (rt *salesBotRuntime) miniAppState(u *salesBotUser) map[string]any {
	topupLo, topupHi := rt.topupLimits()
	lang := u.Lang
	plans := []map[string]any{}
	for _, p := range rt.enabledPlans() {
		// price is this buyer's quoted due without a coupon
		// (campaign + first-buy included): the page displays it
		// and sends it back as expected_price when no coupon was
		// checked, so it must be the amount createPlanOrder
		// charges, not the list price — otherwise a campaign
		// buy loops on price_changed forever.
		quote, _ := rt.quotePlan(u.ID, p.Price, "")
		plans = append(plans, map[string]any{
			"id": p.ID, "label": sbScrubBuyerText(sbPlanLabel(p, lang)), "days": p.Days, "duration_months": p.Months,
			"traffic_gb": p.TrafficGB, "price": quote.Due,
			"list_price": p.Price, "discount": quote.Discount,
			"extra_percent": quote.ExtraPercent,
		})
	}
	subs := []map[string]any{}
	// One gateway/node snapshot for every sub's DNS pair (round
	// 18, Go8): the per-sub dnsPairForClient rescanned and
	// re-decrypted both stores for each subscription.
	dnsResolver := rt.ws.newDNSPairResolver(rt.ws.settings.GetPublicIP())
	for _, sub := range rt.ownSubscriptions(u.ID) {
		client := rt.clientFor(sub)
		if client == nil {
			continue
		}
		// Effective status from the backend, not the raw enabled
		// flag: an enabled-but-expired (or quota-spent) sub used to
		// read "active" in the mini app. Expiry also comes from the
		// client record itself — the stored sub copy goes stale when
		// the plan becomes lifetime (zero expiry).
		expiresAt := int64(0)
		if !client.ExpiresAt.IsZero() {
			expiresAt = client.ExpiresAt.Unix()
		}
		quotaExceeded := client.TrafficLimitGB > 0 &&
			float64(client.TrafficUsedBytes) >= client.TrafficLimitGB*1024*1024*1024
		status := "active"
		switch {
		case !client.Enabled:
			status = "disabled"
		case expiresAt > 0 && expiresAt <= time.Now().Unix():
			status = "expired"
		case quotaExceeded:
			status = "quota_exceeded"
		}
		entry := map[string]any{
			"client_id": sub.PanelClientID, "profile": sub.Profile, "name": sbScrubBuyerText(client.Name),
			"expires_at": expiresAt, "enabled": client.Enabled,
			"status": status, "lifetime": expiresAt == 0,
			"quota_exceeded": quotaExceeded,
			"used_gb":        float64(client.TrafficUsedBytes) / (1024 * 1024 * 1024),
			"limit_gb":       client.TrafficLimitGB,
		}
		if link := rt.ws.subscriptionLinkForClient(client); link != "" {
			entry["link"] = link
		}
		// The owner's own registration secret, next to their link:
		// the portal asks for it and the mini app is where a buyer
		// who lost the delivery card looks. Own subs only (this loop
		// is ownSubscriptions), never another buyer's. In
		// no-password mode deliveryRegisterSecret returns "" and
		// no secret reaches the page at all.
		if secret := rt.deliveryRegisterSecret(client); secret != "" {
			entry["register_secret"] = secret
		}
		if primary, secondary := dnsResolver.pair(client); primary != "" {
			entry["dns_primary"] = primary
			entry["dns_secondary"] = secondary
			entry["dns_pair_status"] = dnsPairStatus(primary, secondary)
		}
		entry["registered_ips"] = client.AllowedIPs
		entry["auto_renew"] = sub.AutoRenew
		entry["auto_renew_max_amount"] = sub.AutoRenewMaxAmount
		if _, price, ok := rt.autoRenewPrice(u, sub); ok && expiresAt > 0 {
			entry["auto_renew_price"] = price
		}
		subs = append(subs, entry)
	}
	orders := []map[string]any{}
	for i, o := range rt.ownOrders(u.ID) {
		if i >= 10 {
			break
		}
		orders = append(orders, map[string]any{
			"id": o.ID, "code": sbOrderCode(o.ID), "kind": o.Kind,
			"status": o.Status, "price": o.Price, "created_at": o.CreatedAt,
			"pay_method": o.PayMethod, "wallet_used": o.WalletUsed,
			"external_due": orderExternalDue(o),
			"can_continue_pay": !o.Paid && (o.Status == "pending" || o.Status == "awaiting_payment") && (o.PayMethod == "online" || o.PayMethod == "wallet_online") &&
				(o.CreatedAt == 0 || rt.now < o.CreatedAt+maxOrderPaymentLifetimeSeconds),
			"can_resend": o.Status == "rejected" && o.Kind != "topup" && o.Kind != "panel_wallet" && (o.PayMethod == "card" || o.PayMethod == "wallet_card") && o.ReceiptResubmits < sbMaxReceiptResubmits && !o.ExternalRefunded,
			"online_id":  o.GatewayID,
		})
	}
	txns := []map[string]any{}
	for _, txn := range rt.walletTxnsFor(u.ID, 10) {
		txns = append(txns, map[string]any{
			"delta": txn.Delta, "kind": txn.Kind,
			"label": walletTxnLabel(txn.Kind, lang), "created_at": txn.CreatedAt,
		})
	}
	tickets := []map[string]any{}
	for _, t := range rt.sortedTickets(false) {
		if t.TelegramUserID != u.ID {
			continue
		}
		msgs := []map[string]any{}
		for _, m := range t.Messages {
			msgs = append(msgs, map[string]any{"from": m.From, "text": sbScrubBuyerText(m.Text), "at": m.At})
		}
		tickets = append(tickets, map[string]any{
			"id": t.ID, "status": t.Status, "messages": msgs, "updated_at": t.UpdatedAt,
		})
		if len(tickets) >= 10 {
			break
		}
	}
	gateways := []map[string]any{}
	for _, def := range rt.enabledGateways() {
		gateways = append(gateways, map[string]any{
			"id": def.ID, "label": sbScrubBuyerText(rt.gatewayConfig(def.ID).buyerLabel(def, lang)),
		})
	}
	invited, earned := rt.referralStats(u.ID)
	brand := sbScrubBuyerText(strings.TrimSpace(rt.cfg.BrandName))
	// Panel section (master bot only; reseller scope and
	// sell_mode=dns report enabled=false and the page hides it).
	panel := map[string]any{"enabled": rt.ws.panelSellEnabled()}
	if rt.ws.panelSellEnabled() {
		settings := rt.ws.loadPaygSettings()
		panel["min_balance"] = settings.PanelMinBalance
		panel["min_charge"] = settings.MinCharge
		panel["fixed_hourly"] = settings.FixedHourly
		panel["user_hourly"] = settings.UserHourly
		// The legacy offer's two caps (first PAYG product),
		// kept for older page builds.
		panel["duration_days"] = settings.PanelDurationDays
		panel["max_users"] = settings.PanelMaxUsers
		// The product catalogue on sale: each product names its
		// model (payg = Pay as you go, manual = دستی/Manual)
		// with duration/user/traffic caps and, for manual, the
		// fixed price — all shown before purchase.
		products := []map[string]any{}
		for _, product := range rt.ws.enabledPanelProducts() {
			// Round 84: due/discount are this buyer's real
			// payable amount after the automatic discount
			// (campaign/first-buy, PAYG floor included) —
			// the page displays and charges exactly this.
			list := panelProductEffectivePrice(product)
			if product.BillingMode != database.BillingManual {
				list = settings.PanelMinBalance
			}
			quote := rt.quotePanelDiscount(u.ID, product, list, 0)
			products = append(products, map[string]any{
				"id": product.ID, "name": sbScrubBuyerText(product.Name),
				"billing_mode":         product.BillingMode,
				"duration_days":        product.DurationDays,
				"duration_months":      product.DurationMonths,
				"max_users":            product.MaxUsers,
				"traffic_cap_gb":       product.TrafficCapGB,
				"price":                panelProductEffectivePrice(product),
				"price_per_user_month": product.PricePerUserMonth,
				"list_price":           list,
				"due":                  quote.Due,
				"discount":             quote.Discount,
			})
		}
		panel["products"] = products
		// The trial button label reads this; resolve exactly like
		// provisionPanel does (shop setting, floor of 1 day / 5 users).
		panel["trial_days"] = rt.panelTrialDays()
		panel["trial_max_users"] = rt.panelTrialCap()
		if existing := rt.ws.resellerByTelegramID(u.ID); existing != nil {
			// Sync first so manual usage/suspension is fresh.
			_, _ = rt.ws.billResellerWallet(existing.ID, rt.now)
			balance := int64(0)
			mode := database.BillingLegacy
			var trafficUsed int64
			var heldWallet *database.ResellerWallet
			if wallet, _ := rt.ws.db.GetResellerWallet(existing.ID); wallet != nil {
				heldWallet = wallet
				balance = wallet.BalanceMicro / paygMicro
				mode = wallet.BillingMode
				trafficUsed = wallet.ManualTrafficUsedBytes
			}
			panel["has_panel"] = true
			panel["username"] = existing.Username
			panel["balance"] = balance
			// The owner's current caps (remaining duration + user
			// cap; 0 cap = unlimited or not enforced for PAYG).
			capUsers := 0
			if existing.UserCapEnforced || mode != database.BillingPayg {
				capUsers = existing.MaxUsers
			}
			remainDays, termExpired := panelTermState(existing, heldWallet, rt.now)
			panel["current_duration_days"] = remainDays
			panel["current_expired"] = termExpired
			panel["current_max_users"] = capUsers
			panel["offer_expires_at"] = existing.PanelOfferExpiresAt
			panel["billing_mode"] = mode
			panel["traffic_cap_bytes"] = existing.TrafficCapBytes
			panel["traffic_cap_gb"] = float64(existing.TrafficCapBytes) / (1024 * 1024 * 1024)
			panel["traffic_used_bytes"] = trafficUsed
			panel["traffic_used_gb"] = float64(trafficUsed) / (1024 * 1024 * 1024)
		} else {
			panel["has_panel"] = false
		}
	}
	return map[string]any{
		"dns_enabled": rt.ws.dnsSellEnabled(), "panel": panel, "servers": rt.miniAppServers(),
		"ip_register_no_password": rt.ws.ipRegisterNoPassword(),
		// Own-mode shop with no serving node: paid sale is off
		// and the page says why (round 18, Go4).
		"no_node": rt.ws.ownNodeMissing(),
		"lang":    lang, "brand": brand,
		"accent": rt.shop().AccentColor, "logo": rt.shop().PanelLogoData,
		"trust": map[string]any{"enabled": rt.shop().TrustEnabled && shopBool(rt.shop().TrustShowButton, true) &&
			strings.HasPrefix(strings.TrimSpace(rt.shop().TrustLink), "https://"),
			"title": sbScrubBuyerText(rt.shop().TrustTitle), "link": strings.TrimSpace(rt.shop().TrustLink)},
		"rules_accepted": rt.rulesAccepted(u),
		"rules_fa":       sbScrubBuyerText(rt.rulesFA()), "rules_en": sbScrubBuyerText(rt.rulesEN()),
		"wallet_enabled": rt.walletEnabled(),
		"balance":        u.WalletBalance,
		"plans":          plans, "subs": subs, "orders": orders,
		"txns": txns, "tickets": tickets, "online": gateways,
		"card_number": strings.TrimSpace(rt.cfg.CardNumber),
		"card_holder": sbScrubBuyerText(strings.TrimSpace(rt.cfg.CardHolder)),
		"referral": map[string]any{
			"link": rt.referralLink(u), "percent": rt.shop().ReferralPercent,
			"invited": invited, "earned": earned,
		},
		"topup_min": topupLo, "topup_max": topupHi,
		"trial": map[string]any{
			"enabled": rt.cfg.TrialEnabled && rt.featureOn("trial") && rt.ws.dnsSellEnabled(),
			"claimed": rt.state.TrialClaims[strconv.FormatInt(u.ID, 10)] != nil,
		},
	}
}
