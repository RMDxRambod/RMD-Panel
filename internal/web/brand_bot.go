package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"io/fs"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/service"
)

// Customer subscription branding + sales-bot settings.
//
// The subscription page shows the CUSTOMER's brand (name + uploaded logo);
// the panel itself stays RMD PANEL. The logo lives in the encrypted settings
// bucket as base64 (max 512 KiB, PNG/JPEG/WebP only — uploaded SVG is refused
// outright, it is a script carrier). The bot token likewise lives only in
// the encrypted settings bucket and is never returned by any API: reads get
// a masked form, writes accept a replacement or keep the stored one.

const (
	subscriptionLogoSettingKey = "subscription_logo"
	salesBotSettingKey         = "sales_bot"
	maxLogoBytes               = 512 << 10
)

type subscriptionLogo struct {
	ContentType string `json:"content_type"`
	DataBase64  string `json:"data_base64"`
}

func (ws *WebServer) loadSubscriptionLogo() (subscriptionLogo, bool) {
	var logo subscriptionLogo
	if ws.db == nil {
		return logo, false
	}
	if err := ws.db.GetSetting(subscriptionLogoSettingKey, &logo); err != nil {
		return logo, false
	}
	return logo, logo.DataBase64 != "" && logo.ContentType != ""
}

// HasSubscriptionLogo reports whether a customer logo is stored (portal).
func (ws *WebServer) HasSubscriptionLogo() bool {
	_, ok := ws.loadSubscriptionLogo()
	return ok
}

// handlePublicSubscriptionLogo is the public /sub-logo mount: the
// portal page references it without credentials, so GET/HEAD stay
// public — but a mutation here must never reach the shared handler.
// Upload/delete live only on the authenticated settings mount;
// answering them here handed logo write access to anyone who could
// reach the panel port.
func (ws *WebServer) handlePublicSubscriptionLogo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	ws.handleSubscriptionLogo(w, r)
}

// handleSubscriptionLogo serves the customer logo. GET is public (the portal
// page references it; it is branding, not a secret) and also mounted under
// the admin namespace for the settings preview. POST/DELETE are reachable
// only through the authenticated settings mount (requireAuth plus the
// role gate, which refuses viewer/operator mutations).
func (ws *WebServer) handleSubscriptionLogo(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		logo, ok := ws.loadSubscriptionLogo()
		if !ok {
			http.NotFound(w, r)
			return
		}
		data, err := base64.StdEncoding.DecodeString(logo.DataBase64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		// Round 60: never trust stored Content-Type (a crafted
		// backup could store text/html); derive from bytes.
		contentType, verr := validateLogoImage(data)
		if verr != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(data)
	case http.MethodPost:
		ws.uploadSubscriptionLogo(w, r)
	case http.MethodDelete:
		if err := ws.db.SetSetting(subscriptionLogoSettingKey, subscriptionLogo{}); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not delete the logo")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "has_logo": false})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST, DELETE")
	}
}

func (ws *WebServer) uploadSubscriptionLogo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	r.Body = http.MaxBytesReader(w, r.Body, maxLogoBytes+(64<<10))
	var data []byte
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(maxLogoBytes); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "لوگو خوانده نشد / Could not read the logo upload (max 512 KiB)")
			return
		}
		file, _, err := r.FormFile("logo")
		if err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "فایل لوگو ارسال نشده است / No logo file was sent")
			return
		}
		defer file.Close()
		data, err = io.ReadAll(io.LimitReader(file, maxLogoBytes+1))
		if err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Could not read the logo upload")
			return
		}
	} else {
		var req struct {
			DataBase64 string `json:"data_base64"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.DataBase64 == "" {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Send the logo as multipart form field \"logo\" or JSON data_base64")
			return
		}
		raw := req.DataBase64
		if i := strings.Index(raw, ","); strings.HasPrefix(raw, "data:") && i >= 0 {
			raw = raw[i+1:]
		}
		decoded, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "data_base64 is not valid base64")
			return
		}
		data = decoded
	}
	contentType, err := validateLogoImage(data)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	logo := subscriptionLogo{ContentType: contentType, DataBase64: base64.StdEncoding.EncodeToString(data)}
	if err := ws.db.SetSetting(subscriptionLogoSettingKey, logo); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the logo")
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": true, "has_logo": true, "content_type": contentType, "size_bytes": len(data),
	})
}

// validateLogoImage accepts PNG/JPEG/WebP by magic bytes (and a real decode
// for PNG/JPEG), rejects SVG and everything else, and caps dimensions.
func validateLogoImage(data []byte) (string, error) {
	return validateLogoImageMax(data, maxLogoBytes)
}

// validateLogoImageMax is validateLogoImage with a caller cap
// (round 34: a wallet-charge receipt may be 600 KB, a reseller
// logo 200 KB; the master logo keeps its 512 KiB).
func validateLogoImageMax(data []byte, maxBytes int) (string, error) {
	return validateImageBytesMax(data, maxBytes, 4096)
}

// validateReceiptImageBytes is the round-59 receipt gate: a
// Telegram receipt file is only ever served inline from the panel
// origin when its actual bytes are a PNG/JPEG/WebP image (magic
// bytes plus a real header decode for PNG/JPEG). The size cap
// matches the Telegram getFile download bound and the dimension
// cap is generous so a tall bank-receipt screenshot still shows;
// anything else must go out as an attachment, never as a
// sniffable document in the panel origin.
func validateReceiptImageBytes(data []byte) (string, error) {
	return validateImageBytesMax(data, 20<<20, 16384)
}

func validateImageBytesMax(data []byte, maxBytes, maxDim int) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("لوگو خالی است / Logo file is empty")
	}
	if len(data) > maxBytes {
		return "", fmt.Errorf("حجم تصویر بیشتر از %d کیلوبایت است / Image exceeds the %d KiB limit", maxBytes/1024, maxBytes/1024)
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("<")) || bytes.Contains(bytes.ToLower(trimmed[:min(len(trimmed), 512)]), []byte("<svg")) {
		return "", fmt.Errorf("لوگوی SVG قبول نیست؛ PNG یا JPG یا WebP بفرستید / SVG logos are not accepted; send PNG, JPG or WebP")
	}
	detected := http.DetectContentType(data)
	switch detected {
	case "image/png", "image/jpeg":
		cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return "", fmt.Errorf("فایل لوگو تصویر معتبر نیست / Logo is not a valid image")
		}
		if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxDim || cfg.Height > maxDim {
			return "", fmt.Errorf("ابعاد لوگو معتبر نیست / Logo dimensions are not acceptable")
		}
		return detected, nil
	case "image/webp":
		if len(data) < 12 || string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
			return "", fmt.Errorf("فایل لوگو تصویر معتبر نیست / Logo is not a valid image")
		}
		return detected, nil
	default:
		return "", fmt.Errorf("فقط لوگوی PNG یا JPG یا WebP قبول است / Only PNG, JPG or WebP logos are accepted")
	}
}

// --- RMD PANEL brand mark -------------------------------------------------

// fallbackBrandSVG is the R mark served when the built logo asset is absent
// (e.g. a build without web/ui), so the panel never shows a broken image.
const fallbackBrandSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" role="img" aria-label="RMD PANEL"><rect x="4" y="4" width="120" height="120" rx="28" fill="#050810" stroke="#22d3ee" stroke-opacity=".55" stroke-width="2"/><path d="M49 88 V42 H68 L79 53.5 L68 65 H49 M64 65 L81 88" fill="none" stroke="#22d3ee" stroke-width="8.5" stroke-linecap="square"/></svg>`

// handleBrandLogo serves web/ui/rmd-panel.svg (the wide wordmark, embedded
// via SetUIFS) with an inline R fallback. Public: it is the product mark on
// the login page.
func (ws *WebServer) handleBrandLogo(w http.ResponseWriter, r *http.Request) {
	ws.serveBrandSVG(w, r, "rmd-panel.svg")
}

// handleBrandMark serves web/ui/rmd-panel-mark.svg — the square mark
// (assets/brand/rmd-panel-mark.svg) used as the favicon and the clear
// square logo on the login page, sidebar and drawer, where
// the wide wordmark would be squeezed illegible. Public for the same
// reason as the wordmark; /favicon.svg is an alias for it.
func (ws *WebServer) handleBrandMark(w http.ResponseWriter, r *http.Request) {
	ws.serveBrandSVG(w, r, "rmd-panel-mark.svg")
}

func (ws *WebServer) serveBrandSVG(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	body := []byte(fallbackBrandSVG)
	if ws.ui != nil && ws.ui.fsys != nil {
		if raw, err := fs.ReadFile(ws.ui.fsys, name); err == nil && len(raw) > 0 {
			body = raw
		}
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

// --- Sales bot settings ----------------------------------------------------

type salesBotSettings struct {
	Enabled bool   `json:"enabled"`
	Token   string `json:"token,omitempty"` // encrypted at rest; never returned
	// AdminID is the one connected Telegram manager chat, captured
	// by the connect code / contact /start — never typed by hand.
	AdminID         string `json:"admin_id,omitempty"`
	ManagerUsername string `json:"manager_username,omitempty"`
	ChannelID       string `json:"channel_id,omitempty"`
	BotUsername     string `json:"bot_username,omitempty"`
	BotID           int64  `json:"bot_id,omitempty"`
	LastTestAt      int64  `json:"last_test_at,omitempty"`
	LastTestOK      bool   `json:"last_test_ok,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	// WebhookSecret authenticates Telegram callbacks; encrypted at rest
	// beside the token and, like it, never returned by any API.
	WebhookSecret    string `json:"webhook_secret,omitempty"`
	WebhookConnected bool   `json:"webhook_connected,omitempty"`
	WebhookURL       string `json:"webhook_url,omitempty"`
	// BotStatus: connected|disabled|error|not_configured.
	BotStatus string `json:"status,omitempty"`
	// Plans is the sellable catalogue, synced with the bot through
	// /api/v1/sales-bot/plans (see service.SalesPlan for the contract).
	Plans          []service.SalesPlan `json:"plans,omitempty"`
	PlansUpdatedAt int64               `json:"plans_updated_at,omitempty"`
	// Syncable shop config (see service.SalesBotConfig).
	BrandName         string  `json:"brand_name,omitempty"`
	WelcomeFA         string  `json:"welcome_fa,omitempty"`
	WelcomeEN         string  `json:"welcome_en,omitempty"`
	RulesFA           string  `json:"rules_fa,omitempty"`
	RulesEN           string  `json:"rules_en,omitempty"`
	SupportFA         string  `json:"support_fa,omitempty"`
	SupportEN         string  `json:"support_en,omitempty"`
	CardNumber        string  `json:"card_number,omitempty"`
	CardHolder        string  `json:"card_holder,omitempty"`
	TrialEnabled      bool    `json:"trial_enabled,omitempty"`
	TrialDays         int     `json:"trial_days,omitempty"`
	TrialQuotaGB      float64 `json:"trial_quota_gb,omitempty"`
	TrialProfile      string  `json:"trial_profile,omitempty"`
	AlertTelegramID   string  `json:"alert_telegram_id,omitempty"`
	RenewalTelegramID string  `json:"renewal_telegram_id,omitempty"`
	OrderTelegramID   string  `json:"order_telegram_id,omitempty"`
	RenewalMessageFA  string  `json:"renewal_message_fa,omitempty"`
	RenewalMessageEN  string  `json:"renewal_message_en,omitempty"`
	BroadcastFA       string  `json:"broadcast_fa,omitempty"`
	BroadcastEN       string  `json:"broadcast_en,omitempty"`
	ReplyFA           string  `json:"reply_fa,omitempty"`
	ReplyEN           string  `json:"reply_en,omitempty"`
	RenewalContact    string  `json:"renewal_contact,omitempty"`
}

type salesBotView struct {
	Enabled          bool   `json:"enabled"`
	HasToken         bool   `json:"has_token"`
	TokenMasked      string `json:"token_masked,omitempty"`
	AdminID          string `json:"admin_id,omitempty"`
	ManagerConnected bool   `json:"manager_connected"`
	ManagerUsername  string `json:"manager_username,omitempty"`
	ChannelID        string `json:"channel_id,omitempty"`
	BotUsername      string `json:"bot_username,omitempty"`
	BotID            int64  `json:"bot_id,omitempty"`
	LastTestAt       int64  `json:"last_test_at,omitempty"`
	LastTestOK       bool   `json:"last_test_ok"`
	LastError        string `json:"last_error,omitempty"`
	// Webhook state of the in-binary bot (never the secret itself).
	WebhookConnected bool   `json:"webhook_connected"`
	WebhookURL       string `json:"webhook_url,omitempty"`
	Status           string `json:"status"`
	// Plans/PlansUpdatedAt/AllowedPlans drive the pricing editor: only
	// allowed profiles may be sold.
	Plans          []service.SalesPlan    `json:"plans"`
	PlansUpdatedAt int64                  `json:"plans_updated_at,omitempty"`
	AllowedPlans   []string               `json:"allowed_plans"`
	Config         service.SalesBotConfig `json:"config"`
	TextDefaults   map[string]string      `json:"text_defaults"`
	Orders         []salesBotOrderView    `json:"orders"`
	// APIGuide is the Persian connection guide the dashboard renders: how the
	// customer's own sales bot talks to this panel's REST API.
	APIGuide   string `json:"api_guide_fa"`
	APIGuideEN string `json:"api_guide_en"`
}

type salesBotOrderView struct {
	ID             string  `json:"id"`
	Kind           string  `json:"kind"`
	TelegramUserID int64   `json:"telegram_user_id"`
	Username       string  `json:"username,omitempty"`
	Profile        string  `json:"profile"`
	Price          int64   `json:"price"`
	Days           int     `json:"days"`
	QuotaGB        float64 `json:"quota_gb"`
	ReceiptText    string  `json:"receipt_text,omitempty"`
	HasReceiptFile bool    `json:"has_receipt_file"`
	Status         string  `json:"status"`
	CreatedAt      int64   `json:"created_at"`
}

const salesBotGuideFA = "ربات فروش داخل خود پنل است و نصب یا کرون جدا لازم ندارد: توکن BotFather را همین‌جا وارد و ربات را فعال کنید و مدیر تلگرام را با دکمهٔ اتصال و کد یک‌بارمصرف وصل کنید (آیدی عددی لازم نیست)؛ پنل خودش webhook تلگرام را روی دامنهٔ HTTPS پنل/اشتراک وصل می‌کند (مسیر /telegram/sales-bot/webhook) و یادآوری‌های انقضا را داخلی می‌فرستد. " +
	"پلن‌ها و قیمت‌ها از همین صفحه یا با دستور مدیر /setprice در ربات تنظیم می‌شوند و در یک رکورد همگام می‌مانند؛ پرداخت کارت‌به‌کارت با رسید و تأیید مدیر، کیف پول یا پرداخت آنلاین فعال است و خرید هیچ نام یا شماره تماسی نمی‌گیرد و اشتراک فقط بعد از تأیید ساخته/تمدید می‌شود. " +
	"خاموش‌کردن ربات یا پاک‌کردن توکن، webhook را از تلگرام حذف می‌کند و «تست اتصال» اتصال را ترمیم می‌کند. توکن ربات و راز webhook هرگز در پاسخ API برنمی‌گردند. " +
	"API فروش (/api/v1/sales-bot/…) برای یکپارچه‌سازی خارجی همچنان در دسترس است ولی برای خود ربات لازم نیست."

const salesBotGuideEN = "The sales bot lives inside the panel itself; no separate install or cron is needed: enter the BotFather token here, enable the bot and connect the Telegram manager with the connect button and one-time code (no numeric ID to type). The panel connects the Telegram webhook on the panel/subscription HTTPS domain itself (path /telegram/sales-bot/webhook) and sends expiry reminders internally. " +
	"Plans and prices are set on this page or with the manager /setprice command in the bot and stay in one synced record; card-to-card with receipt and manager approval, wallet and online payment are supported, buying never asks for a name or phone number, and the subscription is created/renewed only after approval. " +
	"Disabling the bot or clearing the token removes the webhook from Telegram, and Test connection repairs it. The bot token and webhook secret never come back in API responses. " +
	"The sales API (/api/v1/sales-bot/…) stays available for external integration but is not needed for the bot itself."

func maskBotToken(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	if len(token) <= 4 {
		return "••••"
	}
	return "••••••••" + token[len(token)-4:]
}

// migrateBotProfiles rewrites legacy social/combined sales plans and
// trial profile to gaming in place (stored-data migration).
func migrateBotProfiles(bot *salesBotSettings) {
	for i := range bot.Plans {
		if bot.Plans[i].ProfilePlan == "social" || bot.Plans[i].ProfilePlan == "combined" {
			bot.Plans[i].ProfilePlan = "gaming"
		}
	}
	if bot.TrialProfile == "social" || bot.TrialProfile == "combined" {
		bot.TrialProfile = "gaming"
	}
}

func (ws *WebServer) loadSalesBot() salesBotSettings {
	bot, _ := ws.loadSalesBotErr()
	return bot
}

func (ws *WebServer) loadSalesBotErr() (salesBotSettings, error) {
	// Direct scope (round 4): a reseller pass reads the reseller's
	// own bot record; the master setting is never swapped in/out,
	// so a crash mid-pass cannot lose scoped money/orders or leak
	// them into the master bot.
	if ws.salesScope != "" {
		r, err := ws.db.GetReseller(ws.salesScope)
		if err != nil || r == nil {
			return salesBotSettings{}, fmt.Errorf("reseller bot scope unavailable")
		}
		bot := ws.resellerBotSettings(r)
		migrateBotProfiles(&bot)
		return bot, nil
	}
	return ws.loadMasterSalesBotErr()
}

func (ws *WebServer) loadMasterSalesBotErr() (salesBotSettings, error) {
	var bot salesBotSettings
	if ws.db != nil {
		if err := ws.db.GetSetting(salesBotSettingKey, &bot); err != nil {
			return bot, err
		}
	}
	migrateBotProfiles(&bot)
	return bot, nil
}

func (ws *WebServer) loadMasterSalesBot() salesBotSettings {
	bot, _ := ws.loadMasterSalesBotErr()
	return bot
}

func (ws *WebServer) botView(bot salesBotSettings) salesBotView {
	migrateBotProfiles(&bot)
	plans := bot.Plans
	if plans == nil {
		plans = []service.SalesPlan{}
	}
	allowed, _ := ws.allowedPlans()
	if ws.salesScope != "" {
		// A reseller scope sees its own allowed set, never the
		// master's (round 34).
		if r, err := ws.db.GetReseller(ws.salesScope); err == nil && r != nil {
			allowed = r.AllowedPlans
		}
	}
	status := bot.BotStatus
	if status == "" {
		switch {
		case bot.Token == "":
			status = salesBotStatusNotConfigured
		case !bot.Enabled:
			status = salesBotStatusDisabled
		case bot.WebhookConnected:
			status = salesBotStatusConnected
		default:
			status = salesBotStatusError
		}
	}
	state := ws.loadSalesBotState()
	orders := make([]salesBotOrderView, 0, len(state.Orders))
	for _, o := range state.Orders {
		orders = append(orders, salesBotOrderView{ID: o.ID, Kind: o.Kind, TelegramUserID: o.TelegramUserID, Username: o.Username, Profile: sbGamingProfile(o.Profile), Price: o.Price, Days: o.Days, QuotaGB: o.QuotaGB, ReceiptText: o.ReceiptText, HasReceiptFile: o.ReceiptFileID != "" || o.ReceiptData != "", Status: o.Status, CreatedAt: o.CreatedAt})
	}
	sort.Slice(orders, func(i, j int) bool { return orders[i].CreatedAt > orders[j].CreatedAt })
	if len(orders) > 50 {
		orders = orders[:50]
	}
	webhookURL := bot.WebhookURL
	if computed, err := ws.salesBotWebhookURL(); err == nil {
		webhookURL = computed
	}
	return salesBotView{
		Enabled: bot.Enabled, HasToken: bot.Token != "", TokenMasked: maskBotToken(bot.Token),
		AdminID: bot.AdminID, ManagerConnected: bot.AdminID != "",
		ManagerUsername: bot.ManagerUsername,
		ChannelID:       bot.ChannelID, BotUsername: bot.BotUsername,
		BotID: bot.BotID, LastTestAt: bot.LastTestAt, LastTestOK: bot.LastTestOK,
		LastError: bot.LastError, WebhookConnected: bot.WebhookConnected,
		WebhookURL: webhookURL, Status: status,
		Plans: plans, PlansUpdatedAt: bot.PlansUpdatedAt,
		AllowedPlans: allowed, Config: ws.salesBotConfigFor(bot),
		TextDefaults: service.SalesBotTextDefaults(), Orders: orders,
		APIGuide:   salesBotGuideFA,
		APIGuideEN: salesBotGuideEN,
	}
}

var (
	botTokenRe   = regexp.MustCompile(`^\d{5,}:[A-Za-z0-9_-]{20,}$`)
	telegramIDRe = regexp.MustCompile(`^-?\d{1,20}$`)
)

// handleBotSettings: GET returns the masked view; POST saves and then
// reconciles the in-binary bot with Telegram (getMe + setWebhook when
// enabled, deleteWebhook when disabled/cleared/replaced). An empty token
// keeps the stored one; clear_token removes it. A Telegram failure never
// undoes the save: it lands in last_error/status on the returned view.
func (ws *WebServer) handleBotSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		// Under salesBotMu: a reseller scope swap must never leak
		// the reseller's bot/state into the master panel view.
		ws.salesBotMu.Lock()
		view := ws.botView(ws.loadSalesBot())
		ws.salesBotMu.Unlock()
		_ = json.NewEncoder(w).Encode(view)
	case http.MethodPost:
		var req struct {
			Enabled    bool                    `json:"enabled"`
			Token      string                  `json:"token"`
			ClearToken bool                    `json:"clear_token"`
			AdminID    *string                 `json:"admin_id"`
			ChannelID  *string                 `json:"channel_id"`
			Plans      *[]service.SalesPlan    `json:"plans"`
			Config     *service.SalesBotConfig `json:"config"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		ws.salesBotMu.Lock()
		unlock := sync.OnceFunc(ws.salesBotMu.Unlock)
		defer unlock()
		bot := ws.loadSalesBot()
		oldToken := bot.Token
		bot.Enabled = req.Enabled
		// Absent admin/channel ids keep the stored ones: the panel no
		// longer asks for numeric ids, so a save must never erase the
		// connected manager.
		if req.AdminID != nil {
			bot.AdminID = strings.TrimSpace(*req.AdminID)
		}
		if req.ChannelID != nil {
			bot.ChannelID = strings.TrimSpace(*req.ChannelID)
		}
		for _, id := range []string{bot.AdminID, bot.ChannelID} {
			if id != "" && !telegramIDRe.MatchString(id) {
				httpx.WriteJSONError(w, http.StatusBadRequest, "آیدی ادمین/کانال باید عددی باشد / Admin/channel ID must be numeric")
				return
			}
		}
		if req.ClearToken {
			bot.Token = ""
			bot.BotUsername, bot.BotID, bot.LastTestOK = "", 0, false
			bot.WebhookSecret, bot.WebhookURL = "", ""
			bot.WebhookConnected = false
			bot.BotStatus = salesBotStatusNotConfigured
		} else if token := strings.TrimSpace(req.Token); token != "" {
			if !botTokenRe.MatchString(token) {
				httpx.WriteJSONError(w, http.StatusBadRequest, "فرمت توکن ربات درست نیست / Bot token format is invalid")
				return
			}
			if token != bot.Token {
				bot.BotUsername, bot.BotID, bot.LastTestOK, bot.LastError = "", 0, false, ""
				// A new bot gets a fresh webhook secret; the old bot's
				// webhook is deleted during reconciliation.
				bot.WebhookSecret = newSalesBotWebhookSecret()
				bot.WebhookConnected = false
				bot.WebhookURL = ""
			}
			bot.Token = token
		}
		if req.Plans != nil {
			allowed, _ := ws.allowedPlans()
			plans, err := service.ValidateSalesPlans(*req.Plans, allowed)
			if err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			bot.Plans = plans
			bot.PlansUpdatedAt = time.Now().Unix()
		}
		if req.Config != nil {
			c := req.Config
			if c.CardNumber != "" && !sbValidCard(c.CardNumber) {
				httpx.WriteJSONError(w, http.StatusBadRequest, "card_number is invalid")
				return
			}
			if c.TrialDays < 0 || c.TrialDays > 7 || c.TrialQuotaGB < 0 || c.TrialQuotaGB > 1000 {
				httpx.WriteJSONError(w, http.StatusBadRequest, "trial days/quota out of range")
				return
			}
			for _, override := range []string{c.AlertTelegramID, c.RenewalTelegramID, c.OrderTelegramID} {
				if override != "" && !telegramIDRe.MatchString(override) {
					httpx.WriteJSONError(w, http.StatusBadRequest, "destination override must be a numeric Telegram chat id")
					return
				}
			}
			service.StripSalesBotTextDefaults(c)
			bot.BrandName, bot.WelcomeFA, bot.WelcomeEN = c.BrandName, c.WelcomeFA, c.WelcomeEN
			bot.RulesFA, bot.RulesEN = c.RulesFA, c.RulesEN
			bot.SupportFA, bot.SupportEN = c.SupportFA, c.SupportEN
			bot.CardNumber, bot.CardHolder = c.CardNumber, c.CardHolder
			bot.TrialEnabled, bot.TrialDays = c.TrialEnabled, c.TrialDays
			// Gaming-only trial: legacy/unknown trial profiles save as gaming.
			bot.TrialQuotaGB, bot.TrialProfile = c.TrialQuotaGB, "gaming"
			bot.AlertTelegramID = c.AlertTelegramID
			bot.RenewalTelegramID = c.RenewalTelegramID
			bot.OrderTelegramID = c.OrderTelegramID
			bot.RenewalMessageFA, bot.RenewalMessageEN = c.RenewalMessageFA, c.RenewalMessageEN
			bot.BroadcastFA, bot.BroadcastEN = c.BroadcastFA, c.BroadcastEN
			bot.ReplyFA, bot.ReplyEN = c.ReplyFA, c.ReplyEN
			bot.RenewalContact = c.RenewalContact
		}
		if bot.Enabled && bot.Token == "" {
			httpx.WriteJSONError(w, http.StatusBadRequest, "برای فعال‌کردن ربات اول توکن را وارد کنید / Enter the bot token before enabling")
			return
		}
		if strings.HasPrefix(bot.AdminID, "-") {
			httpx.WriteJSONError(w, http.StatusBadRequest, "آیدی مدیر باید آیدی عددی مثبت کاربر تلگرام باشد / Admin ID must be a positive numeric Telegram user id")
			return
		}
		if bot.Enabled && bot.Token != "" && bot.WebhookSecret == "" {
			bot.WebhookSecret = newSalesBotWebhookSecret()
		}
		if err := ws.db.SetSetting(salesBotSettingKey, bot); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save bot settings")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
		defer cancel()
		// Reconcile network outside salesBotMu (round 9).
		unlock()
		ws.reconcileSalesBot(ctx, oldToken, &bot, reconcileOnSave)
		_ = json.NewEncoder(w).Encode(ws.botView(bot))
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

// handleBotTest verifies the stored token (getMe) and, when the bot is
// enabled, repairs its webhook (setWebhook). The token and webhook secret
// never appear in the response or logs.
func (ws *WebServer) handleBotTest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	ws.salesBotMu.Lock()
	bot := ws.loadSalesBot()
	ws.salesBotMu.Unlock()
	if bot.Token == "" {
		httpx.WriteJSONError(w, http.StatusBadRequest, "توکن ربات ثبت نشده است / No bot token is saved yet")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	if friendly := ws.reconcileSalesBot(ctx, bot.Token, &bot, reconcileOnTest); friendly != "" {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": friendly, "bot": ws.botView(bot)})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "bot": ws.botView(bot)})
}

// handleBotConnectCode issues the one-time manager connect code: the
// operator taps the panel button, opens the bot, presses /start and
// sends /connectadmin CODE; the bot registers that chat as the one
// Telegram manager (approvals, alerts, reminders, backup default).
func (ws *WebServer) handleBotConnectCode(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	ws.salesBotMu.Lock()
	defer ws.salesBotMu.Unlock()
	bot := ws.loadSalesBot()
	if bot.Token == "" {
		httpx.WriteJSONError(w, http.StatusBadRequest, "اول توکن ربات را ذخیره کنید / Save the bot token first")
		return
	}
	rt := ws.newSalesBotRuntime(r.Context(), bot)
	code := rt.makeConnectCode()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": true, "code": code,
		"command":      "/connectadmin " + code,
		"bot_username": bot.BotUsername,
		"expires_at":   rt.state.ConnectExpires,
	})
}
