package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/netutil"
)

// The customer sales bot runs inside this binary. Telegram delivers updates
// to a secret-gated webhook on the panel's own public origin; there is no
// separate bot process, polling loop or cron job to install. Saving the bot
// settings (or pressing "test connection") reconciles the webhook with
// Telegram automatically: getMe + setWebhook when enabled, deleteWebhook
// when disabled or when the token is cleared/replaced. The bot token and
// the webhook secret live only in the encrypted settings bucket and are
// never returned by an API, printed, or logged.

const salesBotWebhookPath = "/telegram/sales-bot/webhook"

// --- public-route rate limit (round 11) -------------------------------------
//
// The webhook / mini-app / payment-callback surface is public and
// every request used to run straight into salesBotMu and a whole
// state-blob load, so one flooding IP serialised the whole bot
// behind lock + decrypt + unmarshal. Fixed-window per-IP budgets
// by route kind bound that before any lock or state load. The
// table is a fixed-size hashed array (bounded memory under IP
// rotation). Round 12: the hash is keyed with a per-process
// random seed and each slot is 4-way set-associative. The old
// predictable FNV slot SHARED its counter on collision, so an
// attacker who precomputed an IP colliding with a victim (e.g.
// Telegram's webhook IPs or a payment gateway) could flood that
// slot and block the victim; now a colliding key gets its own
// way and can never spend another key's budget.
const salesPublicRateBuckets = 8192
const salesPublicRateWays = 4

type salesPublicRateBucket struct {
	key    string
	window int64
	count  int
}

var salesPublicRate struct {
	mu      sync.Mutex
	buckets [salesPublicRateBuckets][salesPublicRateWays]salesPublicRateBucket
}

// salesPublicRateSeed keys the bucket hash; generated once per
// process so collision sets cannot be precomputed offline.
var salesPublicRateSeed = func() []byte {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))
		copy(seed, sum[:])
	}
	return seed
}()

func salesPublicRateHash(key string) uint32 {
	mac := hmac.New(sha256.New, salesPublicRateSeed)
	mac.Write([]byte(key))
	return binary.LittleEndian.Uint32(mac.Sum(nil)[:4])
}

// salesPublicRateLimit is the per-IP, per-minute budget by kind.
// Telegram delivers updates from a small set of IPs at high
// aggregate rate, hence the generous update budget; mini-app and
// callback traffic is per-buyer/per-gateway.
func salesPublicRateLimit(kind string) int {
	switch kind {
	case "update":
		return 900
	case "miniapp-page":
		return 300
	case "miniapp-api":
		return 180
	case "callback":
		return 300
	}
	return 300
}

// salesPublicRateAllow records one request and reports whether it
// is inside the budget. now is unix seconds (testable).
func salesPublicRateAllow(kind, ip string, now int64) bool {
	limit := salesPublicRateLimit(kind)
	window := now / 60
	key := kind + "|" + ip
	h := salesPublicRateHash(key)
	salesPublicRate.mu.Lock()
	defer salesPublicRate.mu.Unlock()
	ways := &salesPublicRate.buckets[h&(salesPublicRateBuckets-1)]
	// Own way first; then a free/stale way; only when every way
	// holds a different current-window key evict the smallest
	// counter (a flooding key keeps its high counter and stays
	// limited; the newcomer gets a budget of its own instead of
	// sharing — and being blocked by — a stranger's).
	var slot *salesPublicRateBucket
	for i := range ways {
		if ways[i].key == key && ways[i].window == window {
			slot = &ways[i]
			break
		}
	}
	if slot == nil {
		for i := range ways {
			if ways[i].key == "" || ways[i].window != window {
				slot = &ways[i]
				break
			}
		}
	}
	if slot == nil {
		slot = &ways[0]
		for i := range ways {
			if ways[i].count < slot.count {
				slot = &ways[i]
			}
		}
	}
	if slot.key != key || slot.window != window {
		*slot = salesPublicRateBucket{key: key, window: window}
	}
	slot.count++
	return slot.count <= limit
}

// salesPublicRateGate classifies a public sales request and
// enforces its budget. Returns false when the caller must stop
// (429 already written).
func salesPublicRateGate(w http.ResponseWriter, r *http.Request) bool {
	q := r.URL.Query()
	kind := "update"
	switch {
	case q.Get("pay") == "callback":
		kind = "callback"
	case q.Get("app") == "api":
		kind = "miniapp-api"
	case q.Get("app") == "miniapp":
		kind = "miniapp-page"
	}
	if salesPublicRateAllow(kind, netutil.ClientIP(r), time.Now().Unix()) {
		return true
	}
	w.Header().Set("Retry-After", "60")
	httpx.WriteJSONError(w, http.StatusTooManyRequests, "too many requests")
	return false
}

// salesBotStateSettingKey holds the bot's runtime state (users, orders,
// linked subscriptions, support requests, reminders) in the same encrypted
// settings bucket, beside — never inside — the sales_bot settings record,
// so a settings save can never clobber shop state and vice versa.
const salesBotStateSettingKey = "sales_bot_state"

const (
	salesBotStatusConnected     = "connected"
	salesBotStatusDisabled      = "disabled"
	salesBotStatusError         = "error"
	salesBotStatusNotConfigured = "not_configured"
)

// --- Telegram Bot API client -------------------------------------------------

// telegramError is a sanitised Bot API failure. It never carries the bot
// token or the request URL (which embeds the token).
type telegramError struct {
	msg          string
	unauthorized bool
	// status is the Bot API HTTP status (0 for a transport
	// failure: timeout, DNS, connection reset — the message may
	// or may not have landed).
	status int
}

// effectRefused reports whether err is Telegram explicitly
// refusing the message effect itself (round 18, Go5): a 400
// whose description names the effect. Only then may the caller
// resend without the effect. A timeout or 429 must never
// trigger the resend — the first message may already have
// landed, and the retry would duplicate it.
func effectRefused(err error) bool {
	var te *telegramError
	if !errorAsTelegram(err, &te) || te.status != http.StatusBadRequest {
		return false
	}
	return strings.Contains(strings.ToLower(te.msg), "effect")
}

func (e *telegramError) Error() string { return e.msg }

// telegramCall POSTs one Bot API method and decodes result into out (may be
// nil). The token travels only in the request path to Telegram itself.
func (ws *WebServer) telegramCall(ctx context.Context, token, method string, payload any, out any) error {
	base := ws.telegramAPIBase
	if base == "" {
		base = "https://api.telegram.org"
	}
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return &telegramError{msg: "could not encode telegram request"}
		}
		body = bytes.NewReader(raw)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost,
		strings.TrimRight(base, "/")+"/bot"+token+"/"+method, body)
	if err != nil {
		return &telegramError{msg: "could not build telegram request"}
	}
	req.Header.Set("Content-Type", "application/json")
	client := ws.telegramHTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		// err may embed the URL (and with it the token): never surface it.
		return &telegramError{msg: "could not reach telegram"}
	}
	defer resp.Body.Close()
	var answer struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		Description string          `json:"description"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&answer)
	if resp.StatusCode != http.StatusOK || !answer.OK {
		desc := scrubTelegramSecret(answer.Description, token)
		if desc == "" {
			desc = fmt.Sprintf("telegram answered HTTP %d", resp.StatusCode)
		}
		return &telegramError{
			msg:          desc,
			unauthorized: resp.StatusCode == http.StatusUnauthorized || strings.Contains(strings.ToLower(desc), "unauthorized"),
			status:       resp.StatusCode,
		}
	}
	if out != nil && len(answer.Result) > 0 {
		if err := json.Unmarshal(answer.Result, out); err != nil {
			return &telegramError{msg: "telegram sent an unreadable answer"}
		}
	}
	return nil
}

func scrubTelegramSecret(text, token string) string {
	if token != "" {
		text = strings.ReplaceAll(text, token, "***")
	}
	return strings.TrimSpace(text)
}

// friendlyTelegramError turns a Bot API failure into the bilingual message
// stored as last_error and shown to the operator. It names the fix, never
// the token.
func friendlyTelegramError(err error, what string) string {
	var te *telegramError
	if ok := errorAsTelegram(err, &te); ok && te.unauthorized {
		return "تلگرام توکن ربات را قبول نکرد؛ توکن را از BotFather دوباره بگیرید / Telegram rejected the bot token; get a fresh token from BotFather"
	}
	detail := ""
	if err != nil {
		detail = err.Error()
	}
	switch what {
	case "webhook":
		return "اتصال webhook ربات به تلگرام برقرار نشد (" + detail + ")؛ دامنه و HTTPS پنل را بررسی و دوباره «تست اتصال» را بزنید / Could not register the bot webhook with Telegram (" + detail + "); check the panel domain/HTTPS and run the connection test again"
	case "delete":
		return "ربات خاموش شد ولی حذف webhook در تلگرام ناموفق بود (" + detail + ")؛ پیام‌های ورودی نادیده گرفته می‌شوند / The bot is off but removing its Telegram webhook failed (" + detail + "); incoming updates are ignored"
	default:
		return "اتصال به تلگرام برقرار نشد (" + detail + ") / Could not reach Telegram (" + detail + ")"
	}
}

func errorAsTelegram(err error, target **telegramError) bool {
	for err != nil {
		if te, ok := err.(*telegramError); ok {
			*target = te
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// --- webhook URL --------------------------------------------------------------

// salesBotWebhookURL builds the public webhook address from the configured
// domains only — never from a request's Host header. The subscription
// origin wins when it names an HTTPS domain (the subscriber listener and
// the panel listener both serve the webhook path, so a customer domain on
// its own port still receives updates); otherwise the effective panel
// domain on the panel port is used. Telegram requires an HTTPS domain, so
// an IP-only or plain-HTTP panel gets a clear error instead of a webhook
// registration that can never work.
func (ws *WebServer) salesBotWebhookURL() (string, error) {
	if ws.subSettings == nil || ws.subSettings.IsEnabled() {
		if origin := ws.subscriptionOrigin(); origin != "" {
			if u, err := url.Parse(origin); err == nil && u.Scheme == "https" && isDomainHost(u.Hostname()) {
				return origin + salesBotWebhookPath, nil
			}
		}
	}
	if domain := ws.effectivePanelDomain(); domain != "" {
		origin := "https://" + domain
		if port := ws.settings.WebPort; port > 0 && port != 443 {
			origin += ":" + strconv.Itoa(port)
		}
		return origin + salesBotWebhookPath, nil
	}
	// IP mode with a valid shortlived certificate: Telegram accepts
	// an HTTPS webhook on an IP host, but only on ports
	// 443/80/88/8443. On any other panel port the registration
	// could never work, so refuse here with the real reason
	// instead of letting setWebhook fail opaquely.
	if ip, ok := ws.ipCertHTTPSReady(); ok {
		switch ws.settings.WebPort {
		case 443, 80, 88, 8443:
			return ipOrigin(ip, ws.settings.WebPort) + salesBotWebhookPath, nil
		}
		return "", fmt.Errorf("telegram webhook port not allowed for IP panel")
	}
	return "", fmt.Errorf("no https panel domain is configured")
}

func isDomainHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	return strings.Contains(host, ".")
}

const salesBotNoDomainError = "برای ربات فروش یا دامنهٔ HTTPS پنل (یا دامنهٔ اشتراک) را تنظیم کنید، یا در حالت IP صبر کنید گواهی IP صادر شود و پورت پنل یکی از 443/80/88/8443 باشد (تلگرام وبهوک را فقط روی این پورت‌ها قبول می‌کند) / Set an HTTPS panel (or subscription) domain, or in IP mode wait for the IP certificate and use panel port 443/80/88/8443 (Telegram accepts webhooks only on those ports)"

func newSalesBotWebhookSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return hex.EncodeToString(b)
}

// --- reconciliation: settings save / test / scheduler -------------------------

type salesBotReconcileMode int

const (
	reconcileOnSave salesBotReconcileMode = iota
	reconcileOnTest
	reconcileOnSchedule
)

// reconcileSalesBot brings Telegram in line with the saved settings
// and records username/id/status/last_error/webhook_connected on bot,
// persisting it. The caller has already saved bot, so the webhook
// handler can authenticate updates the moment setWebhook lands.
// A Telegram failure never undoes the settings save: it is reported through
// bot.LastError (and the returned friendly string) instead.
//
// oldToken is the token stored before this save ("" when unchanged is not
// distinguishable, so callers pass the previous value verbatim).
func (ws *WebServer) reconcileSalesBot(ctx context.Context, oldToken string, bot *salesBotSettings, mode salesBotReconcileMode) string {
	ws.salesReconcileMu.Lock()
	defer ws.salesReconcileMu.Unlock()
	return ws.reconcileSalesBotLocked(ctx, oldToken, bot, mode)
}

// reconcileSalesBotLocked does the Telegram network work WITHOUT
// salesBotMu (round 9); each save takes it briefly (scope-safe:
// master bot only). Callers must not hold salesBotMu.
func (ws *WebServer) reconcileSalesBotLocked(ctx context.Context, oldToken string, bot *salesBotSettings, mode salesBotReconcileMode) string {
	saveBot := func() {
		ws.salesBotMu.Lock()
		defer ws.salesBotMu.Unlock()
		if ws.salesScope != "" {
			return
		}
		// Round 9: bot is a snapshot from before the Telegram
		// network calls. Saving it whole overwrote any settings
		// saved meanwhile (plans, texts, card, token rotation).
		// Merge only the reconcile-owned fields onto the freshest
		// record; if the token/enabled switch moved on, this
		// reconcile's verdict describes a configuration that no
		// longer exists, so drop it — the newer save reconciles
		// itself.
		fresh, err := ws.loadMasterSalesBotErr()
		if err != nil {
			return
		}
		if fresh.Token != bot.Token || fresh.Enabled != bot.Enabled {
			return
		}
		fresh.BotStatus = bot.BotStatus
		fresh.WebhookConnected = bot.WebhookConnected
		fresh.WebhookURL = bot.WebhookURL
		fresh.LastTestOK = bot.LastTestOK
		fresh.LastTestAt = bot.LastTestAt
		fresh.BotID = bot.BotID
		fresh.BotUsername = bot.BotUsername
		fresh.LastError = bot.LastError
		if fresh.WebhookSecret == "" {
			fresh.WebhookSecret = bot.WebhookSecret
		} else {
			// Register the stored secret with Telegram, not the
			// snapshot's, or callbacks would fail authentication.
			bot.WebhookSecret = fresh.WebhookSecret
		}
		_ = ws.saveSalesBot(fresh)
	}
	// A replaced or cleared token must not keep receiving updates.
	if oldToken != "" && oldToken != bot.Token {
		_ = ws.telegramCall(ctx, oldToken, "deleteWebhook", map[string]any{"drop_pending_updates": false}, nil)
	}
	if bot.Token == "" {
		bot.BotStatus = salesBotStatusNotConfigured
		bot.WebhookConnected = false
		bot.WebhookURL = ""
		bot.LastTestOK = false
		saveBot()
		return ""
	}
	if !bot.Enabled {
		bot.WebhookConnected = false
		bot.BotStatus = salesBotStatusDisabled
		if mode == reconcileOnSave {
			// Turning the bot off removes its webhook with the stored
			// token. Even if Telegram refuses, the handler drops updates
			// while disabled, so the shop is off either way.
			if err := ws.telegramCall(ctx, bot.Token, "deleteWebhook", map[string]any{"drop_pending_updates": false}, nil); err != nil {
				bot.LastError = friendlyTelegramError(err, "delete")
				bot.LastTestOK = false
				saveBot()
				return bot.LastError
			}
			bot.WebhookURL = ""
			bot.LastError = ""
			bot.LastTestOK = false
			saveBot()
			return ""
		}
		// Test/scheduler while disabled: verify the token only; never
		// resurrect a webhook the operator switched off.
		if mode == reconcileOnSchedule {
			saveBot()
			return ""
		}
	}

	// getMe first: the username/id are worth recording even when the
	// webhook step then fails (e.g. no HTTPS domain yet).
	bot.LastTestAt = time.Now().Unix()
	var me struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
	}
	if err := ws.telegramCall(ctx, bot.Token, "getMe", map[string]any{}, &me); err != nil {
		bot.LastTestOK = false
		bot.WebhookConnected = false
		bot.BotStatus = salesBotStatusError
		bot.LastError = friendlyTelegramError(err, "getme")
		saveBot()
		return bot.LastError
	}
	bot.BotID = me.ID
	bot.BotUsername = me.Username
	if !bot.Enabled { // connection test of a disabled bot
		bot.LastTestOK = true
		bot.LastError = ""
		saveBot()
		return ""
	}

	webhookURL, err := ws.salesBotWebhookURL()
	if err != nil {
		bot.LastTestOK = false
		bot.WebhookConnected = false
		bot.BotStatus = salesBotStatusError
		bot.LastError = salesBotNoDomainError
		saveBot()
		return bot.LastError
	}
	if bot.WebhookSecret == "" {
		bot.WebhookSecret = newSalesBotWebhookSecret()
	}
	// Persist the secret before Telegram can call back with it.
	saveBot()
	err = ws.telegramCall(ctx, bot.Token, "setWebhook", map[string]any{
		"url":             webhookURL,
		"secret_token":    bot.WebhookSecret,
		"allowed_updates": []string{"message", "callback_query"},
	}, nil)
	if err != nil {
		bot.LastTestOK = false
		bot.WebhookConnected = false
		bot.BotStatus = salesBotStatusError
		bot.LastError = friendlyTelegramError(err, "webhook")
		saveBot()
		return bot.LastError
	}
	// Modern command menu (best effort; never blocks the connection).
	_ = ws.telegramCall(ctx, bot.Token, "setMyCommands", map[string]any{
		"commands": []map[string]string{
			{"command": "start", "description": "Main menu"},
			{"command": "buy", "description": "Buy subscription"},
			{"command": "mysubs", "description": "My subscriptions"},
			{"command": "myorders", "description": "My orders"},
			{"command": "wallet", "description": "Wallet"},
			{"command": "referral", "description": "Invite friends"},
			{"command": "tickets", "description": "Tickets"},
			{"command": "support", "description": "Support"},
			{"command": "rules", "description": "Rules"},
			{"command": "language", "description": "Language / زبان"},
			{"command": "cancel", "description": "Cancel"},
		},
	}, nil)
	_ = ws.telegramCall(ctx, bot.Token, "setMyCommands", map[string]any{
		"language_code": "fa",
		"commands": []map[string]string{
			{"command": "start", "description": "منوی اصلی"},
			{"command": "buy", "description": "خرید اشتراک"},
			{"command": "mysubs", "description": "اشتراک‌های من"},
			{"command": "myorders", "description": "سفارش‌های من"},
			{"command": "wallet", "description": "کیف پول"},
			{"command": "referral", "description": "زیرمجموعه‌گیری"},
			{"command": "tickets", "description": "تیکت‌ها"},
			{"command": "support", "description": "پشتیبانی"},
			{"command": "rules", "description": "قوانین"},
			{"command": "language", "description": "زبان / Language"},
			{"command": "cancel", "description": "لغو"},
		},
	}, nil)
	// Mini app menu button beside the message box (best effort).
	if origin := ws.salesPublicOrigin(); origin != "" {
		_ = ws.telegramCall(ctx, bot.Token, "setChatMenuButton", map[string]any{
			"menu_button": map[string]any{
				"type": "web_app", "text": "فروشگاه",
				"web_app": map[string]any{"url": origin + salesBotWebhookPath + "?app=miniapp"},
			},
		}, nil)
	}
	bot.WebhookURL = webhookURL
	bot.WebhookConnected = true
	bot.BotStatus = salesBotStatusConnected
	bot.LastTestOK = true
	bot.LastError = ""
	saveBot()
	return ""
}

func (ws *WebServer) saveSalesBot(bot salesBotSettings) error {
	migrateBotProfiles(&bot)
	if ws.salesScope != "" {
		r, err := ws.db.GetReseller(ws.salesScope)
		if err != nil || r == nil {
			return fmt.Errorf("reseller bot scope unavailable")
		}
		return ws.persistResellerBotSettings(r, bot)
	}
	if ws.db != nil {
		return ws.db.SetSetting(salesBotSettingKey, bot)
	}
	return nil
}

// --- webhook endpoint ----------------------------------------------------------

// runSalesPass runs one bot pass under salesBotMu with Telegram
// sends deferred, then flushes them AFTER unlocking (round 9).
// State mutation stays serialised; network latency does not.
func (ws *WebServer) runSalesPass(ctx context.Context, fn func()) {
	queue := &[]telegramSendJob{}
	ws.salesBotMu.Lock()
	ws.salesSendQueue = queue
	fn()
	ws.salesSendQueue = nil
	ws.salesBotMu.Unlock()
	ws.flushTelegramSends(ctx, queue)
}

func (ws *WebServer) flushTelegramSends(ctx context.Context, queue *[]telegramSendJob) {
	if queue == nil {
		return
	}
	for _, job := range *queue {
		if err := ws.telegramCall(ctx, job.token, job.method, job.payload, nil); err != nil {
			if _, has := job.payload["message_effect_id"]; has && effectRefused(err) {
				// Effect explicitly refused: resend the same
				// message without it rather than losing it.
				// Timeout/429 never resends (duplicate risk).
				retry := map[string]any{}
				for k, v := range job.payload {
					if k != "message_effect_id" {
						retry[k] = v
					}
				}
				if err2 := ws.telegramCall(ctx, job.token, job.method, retry, nil); err2 == nil {
					continue
				} else {
					err = err2
				}
			}
			log.Printf("[SalesBot] deferred %s failed: %v", job.method, err)
		}
	}
}

// handleSalesBotWebhook is the public Telegram entry point. It is mounted
// in BuildHandler (panel listener) and on the subscriber surface (a
// customer subscription domain on its own port), always behind the domain
// lock and the per-bot secret Telegram echoes in
// X-Telegram-Bot-Api-Secret-Token, compared in constant time. Updates are
// processed synchronously and always acknowledged once authenticated, so
// Telegram does not redeliver (and duplicate) them; update_id dedupe in
// the stored state covers the retries that still happen.
func (ws *WebServer) handleSalesBotWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		httpx.WriteMethodNotAllowed(w, "GET, POST")
		return
	}
	// Round 9 lock split: the mini-app page needs no lock, the
	// mini-app API and bot updates run as deferred-send passes
	// (state serialised, Telegram sends flushed after unlock),
	// and the payment callback verifies with the gateway outside
	// the lock entirely (sales_gateway.go).
	switch r.URL.Query().Get("app") {
	case "miniapp":
		if r.Method != http.MethodGet {
			httpx.WriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		ws.serveMiniAppPage(w, r)
		return
	case "api":
		if r.Method != http.MethodPost {
			httpx.WriteJSONError(w, http.StatusNotFound, "not found")
			return
		}
		ws.runSalesPass(r.Context(), func() { ws.handleMiniAppAPI(w, r) })
		return
	}
	if r.URL.Query().Get("pay") == "callback" {
		ws.handleGatewayCallbackScoped(w, r, nil)
		return
	}
	if r.Method != http.MethodPost {
		httpx.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	// Parse before the lock; secret check + inbox dedupe under a
	// short lock (loadSalesBot is scope-sensitive).
	var update salesBotUpdate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&update); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid update")
		return
	}
	ws.salesBotMu.Lock()
	bot := ws.loadSalesBot()
	secret := r.Header.Get("X-Telegram-Bot-Api-Secret-Token")
	if bot.WebhookSecret == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(bot.WebhookSecret)) != 1 {
		ws.salesBotMu.Unlock()
		httpx.WriteJSONError(w, http.StatusForbidden, "forbidden")
		return
	}
	var inboxID string
	var inboxErr error
	if bot.Enabled && bot.Token != "" {
		// Durable inbox first: a crash during processing replays
		// from the inbox instead of losing the update.
		inboxID, inboxErr = ws.appendSalesInbox("", update)
	}
	ws.salesBotMu.Unlock()
	if inboxErr != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "inbox unavailable")
		return
	}
	if bot.Enabled && bot.Token != "" {
		ws.runSalesPass(r.Context(), func() {
			ws.processSalesBotUpdate(r.Context(), bot, update)
		})
		ws.removeSalesInbox(inboxID)
	}
	// Disabled bot: acknowledge and drop, so a webhook Telegram could not
	// delete does not retry forever.
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

// --- internal scheduler --------------------------------------------------------

// runSalesBotScheduler is the in-binary replacement for the old cron job:
// expiry reminders (7/3/1 days) and webhook self-healing (a domain
// configured after the bot was enabled, or a webhook Telegram dropped,
// reconnects without operator action). Started by Start beside the backup
// and auto-update loops; the timed backup schedule is untouched.
// recoverStuckProvisioningAllScopes runs the provisioning
// recovery sweep (round 10) for the master bot and every reseller
// bot scope with a stranded paid order. Reseller scopes are
// probed without the lock first (only the orders field is read;
// a stale probe merely runs a sweep that finds nothing), then
// all recovery runs as one deferred-send pass under salesBotMu,
// so delivery messages flush after the lock is released.
func (ws *WebServer) recoverStuckProvisioningAllScopes(ctx context.Context) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[SalesBot] provisioning recovery panic recovered: %v", rec)
		}
	}()
	if ws.db == nil {
		return
	}
	now := time.Now().Unix()
	var scopes []string
	if resellers, err := ws.db.ListResellers(); err == nil {
		for i := range resellers {
			var probe struct {
				Orders map[string]*salesBotOrder `json:"orders,omitempty"`
			}
			if err := ws.db.GetSetting(salesBotStateKey(resellers[i].ID), &probe); err != nil {
				continue
			}
			for _, o := range probe.Orders {
				if stuckProvisioningOrder(o, now) {
					scopes = append(scopes, resellers[i].ID)
					break
				}
			}
		}
	}
	ws.runSalesPass(ctx, func() {
		rt := ws.newSalesBotRuntime(ctx, ws.loadSalesBot())
		if n := rt.recoverStuckProvisioning(); n > 0 {
			log.Printf("[SalesBot] recovered %d stuck provisioning order(s)", n)
		}
		for _, scope := range scopes {
			r, err := ws.db.GetReseller(scope)
			if err != nil || r == nil {
				continue
			}
			_ = ws.withResellerBotScope(r, func() {
				rt := ws.newSalesBotRuntime(ctx, ws.loadSalesBot())
				if n := rt.recoverStuckProvisioning(); n > 0 {
					log.Printf("[SalesBot] recovered %d stuck provisioning order(s) in reseller scope", n)
				}
			})
		}
	})
}

// salesScopeHasLightWork probes one scope's stored state
// (outside the lock, like the provisioning-recovery probe) for
// work the per-minute pass would actually do: a due card-receipt
// approval (mode none/auto) or an auto-renew sub inside its
// window. A stale probe merely runs a pass that finds nothing.
func (ws *WebServer) salesScopeHasLightWork(scope string, now int64) bool {
	var probe struct {
		Shop struct {
			CardReviewMode  string `json:"card_review_mode,omitempty"`
			CardAutoMinutes int    `json:"card_auto_minutes,omitempty"`
		} `json:"shop,omitempty"`
		Orders        map[string]*salesBotOrder        `json:"orders,omitempty"`
		Subscriptions map[string]*salesBotSubscription `json:"subscriptions,omitempty"`
	}
	if err := ws.db.GetSetting(salesBotStateKey(scope), &probe); err != nil {
		return false
	}
	shop := salesShopConfig{
		CardReviewMode:  probe.Shop.CardReviewMode,
		CardAutoMinutes: probe.Shop.CardAutoMinutes,
	}
	shop.ensure()
	if shop.CardReviewMode == "none" || shop.CardReviewMode == "auto" {
		for _, o := range probe.Orders {
			if o == nil || o.Status != "pending" ||
				(o.PayMethod != "card" && o.PayMethod != "wallet_card") ||
				!orderHasReceipt(o) {
				continue
			}
			if shop.CardReviewMode == "none" {
				return true
			}
			receiptAt := o.UpdatedAt
			if receiptAt == 0 {
				receiptAt = o.CreatedAt
			}
			if now-receiptAt >= int64(shop.CardAutoMinutes)*60 {
				return true
			}
		}
	}
	for _, sub := range probe.Subscriptions {
		if sub != nil && sub.AutoRenew &&
			(sub.ExpiresAt == 0 ||
				(sub.ExpiresAt <= now+86400 && sub.ExpiresAt >= now-7*86400)) {
			return true
		}
	}
	return false
}

// runSalesLightJobsAllScopes is the per-minute light pass
// (round 80): card-receipt sweep (none + auto) and wallet
// auto-renewals, in the master scope AND every reseller scope
// with due work. The old half-hour reminder pass was master-only
// and auto-only, so a short auto delay waited up to 30 extra
// minutes, a mode switched to none never settled already-pending
// orders, and reseller scopes never swept or auto-renewed at all.
func (ws *WebServer) runSalesLightJobsAllScopes(ctx context.Context) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[SalesBot] light jobs panic recovered: %v", rec)
		}
	}()
	if ws.db == nil {
		return
	}
	now := time.Now().Unix()
	masterWork := ws.salesScopeHasLightWork("", now)
	var scopes []string
	if resellers, err := ws.db.ListResellers(); err == nil {
		for i := range resellers {
			r := &resellers[i]
			if !r.Enabled || !r.BotEnabled || r.BotToken == "" {
				continue
			}
			if ws.salesScopeHasLightWork(r.ID, now) {
				scopes = append(scopes, r.ID)
			}
		}
	}
	if !masterWork && len(scopes) == 0 {
		return
	}
	ws.runSalesPass(ctx, func() {
		if masterWork {
			if bot := ws.loadSalesBot(); bot.Enabled && bot.Token != "" {
				rt := ws.newSalesBotRuntime(ctx, bot)
				rt.processAutoRenewals()
				rt.sweepCardReceipts()
				_ = rt.saveState()
			}
		}
		for _, scope := range scopes {
			r, err := ws.db.GetReseller(scope)
			if err != nil || r == nil || !r.Enabled || !r.BotEnabled || r.BotToken == "" {
				continue
			}
			_ = ws.withResellerBotScope(r, func() {
				rt := ws.newSalesBotRuntime(ctx, ws.loadSalesBot())
				rt.processAutoRenewals()
				rt.sweepCardReceipts()
				_ = rt.saveState()
			})
		}
	})
}

func (ws *WebServer) runSalesBotScheduler(ctx context.Context) {
	tick := func() {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[SalesBot] scheduler panic recovered: %v", rec)
			}
		}()
		// Paid orders stranded mid-provisioning recover even
		// when the bot is currently disabled: the money was
		// taken, the subscription is owed.
		ws.recoverStuckProvisioningAllScopes(ctx)
		// Card sweep + auto-renewals in every scope, even when
		// the master bot itself is disabled (reseller bots may
		// still be live); the pass checks each bot itself.
		ws.runSalesLightJobsAllScopes(ctx)
		var bot salesBotSettings
		ws.runSalesPass(ctx, func() {
			ws.replaySalesInbox(ctx)
			bot = ws.loadSalesBot()
		})
		if !bot.Enabled || bot.Token == "" {
			return
		}
		if !bot.WebhookConnected || bot.WebhookURL != mustSalesBotWebhookURL(ws) {
			cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			ws.reconcileSalesBot(cctx, bot.Token, &bot, reconcileOnSchedule)
			cancel()
			ws.salesBotMu.Lock()
			bot = ws.loadSalesBot()
			ws.salesBotMu.Unlock()
		}
		// Reminders deliver outside the lock (collect/mark inside).
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		ws.sendSalesBotReminders(cctx, bot)
		cancel()
	}
	// Catch up shortly after boot (reminders that fell due while the panel
	// was down), then settle into a half-hour rhythm; reminder dedupe in
	// the stored state makes every extra pass harmless.
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	// Provisioning recovery runs on its own faster rhythm
	// (round 10): a stranded paid order must not wait for the
	// half-hour reminder pass.
	recovery := time.NewTicker(5 * time.Minute)
	defer recovery.Stop()
	// Round 80: card-receipt sweep + auto-renewals check every
	// minute (light probe first), so a short auto-approve delay
	// is honoured instead of waiting for the half-hour pass.
	light := time.NewTicker(time.Minute)
	defer light.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			tick()
			timer.Reset(30 * time.Minute)
		case <-recovery.C:
			ws.recoverStuckProvisioningAllScopes(ctx)
		case <-light.C:
			ws.runSalesLightJobsAllScopes(ctx)
		}
	}
}

func mustSalesBotWebhookURL(ws *WebServer) string {
	u, err := ws.salesBotWebhookURL()
	if err != nil {
		return ""
	}
	return u
}
