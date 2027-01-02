package web

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/service"
)

// Bot web panel API (1.0.35): the React /sales tree (host-panel
// Faoxima layout) edits the same sales_bot_state / sales_bot records
// the Telegram bot runtime uses. One GET returns the whole panel
// state (secrets masked/write-only); POST actions mutate under
// salesBotMu and save once, exactly like a bot admin action.

type salesGatewayView struct {
	ID         string `json:"id"`
	LabelFA    string `json:"label_fa"`
	LabelEN    string `json:"label_en"`
	Custom     bool   `json:"custom,omitempty"`
	Enabled    bool   `json:"enabled"`
	Configured bool   `json:"configured"`
	WebhookURL string `json:"webhook_url,omitempty"`
	// PanelWebhook: seller registers WebhookURL in the gateway's own
	// panel; otherwise it is the per-order callback base.
	PanelWebhook bool                    `json:"panel_webhook,omitempty"`
	Fields       []salesGatewayFieldView `json:"fields"`
}

type salesGatewayFieldView struct {
	Name     string `json:"name"`
	LabelFA  string `json:"label_fa"`
	LabelEN  string `json:"label_en"`
	Secret   bool   `json:"secret,omitempty"`
	Value    string `json:"value,omitempty"` // non-secret only
	HasValue bool   `json:"has_value"`
}

func (ws *WebServer) salesPanelView() map[string]any {
	bot := ws.loadSalesBot()
	st := ws.loadSalesBotState()
	st.Shop.ensure()
	shop := st.Shop

	gateways := make([]salesGatewayView, 0, len(salesGatewayDefs))
	for _, def := range salesGatewayDefs {
		cfg := shop.Gateways[def.ID]
		gv := salesGatewayView{ID: def.ID, LabelFA: def.Label, LabelEN: def.LabelE, Custom: def.Custom}
		if cfg != nil {
			gv.Enabled = cfg.Enabled
			gv.Configured = cfg.configured(def)
		}
		// Every gateway shows its callback/webhook address in the web
		// panel (all 15, not only panel-webhook ones): panel-webhook
		// gateways need it registered in their own panel, the rest
		// receive it per-order as the return/callback URL.
		gv.PanelWebhook = salesPanelWebhookGateways[def.ID]
		if origin := ws.salesPublicOrigin(); origin != "" {
			// Round 14: scoped address — a reseller registering
			// the unscoped URL in a panel-webhook gateway sent
			// its payments to the master bot, where they never
			// settled.
			gv.WebhookURL = origin + salesBotWebhookPath + ws.salesScopePathSuffix() + "?pay=callback&gw=" + def.ID
		}
		for _, f := range def.Fields {
			fv := salesGatewayFieldView{Name: f.Name, LabelFA: f.Label, LabelEN: f.LabelE, Secret: f.Secret}
			if cfg != nil {
				v := cfg.field(f.Name)
				fv.HasValue = v != ""
				if !f.Secret {
					fv.Value = v
				}
			}
			gv.Fields = append(gv.Fields, fv)
		}
		gateways = append(gateways, gv)
	}
	// Gateways config without secrets: the panel edits fields through
	// the gateway views above; shop.gateways is stripped here.
	shopView := shop
	shopView.Gateways = nil
	if ws.salesScope != "" {
		// Master-only shop fields never ride a reseller view.
		shopView.PausePanel = false
		shopView.PanelTrialDays = nil
		shopView.PanelTrialCap = 0
	}

	// Per-user aggregates in one pass each (round 9): the old
	// nested loops were O(U x (S+O+U)) under salesBotMu, so the
	// panel view stalled every bot update quadratically as the
	// buyer base grew.
	subsByUser := map[int64]int{}
	for _, sub := range st.Subscriptions {
		if sub != nil {
			subsByUser[sub.TelegramUserID]++
		}
	}
	type orderAgg struct {
		count int
		spent int64
	}
	ordersByUser := map[int64]*orderAgg{}
	for _, o := range st.Orders {
		if o != nil && o.Status == "approved" {
			agg := ordersByUser[o.TelegramUserID]
			if agg == nil {
				agg = &orderAgg{}
				ordersByUser[o.TelegramUserID] = agg
			}
			agg.count++
			agg.spent += o.Price
		}
	}
	invitedByUser := map[int64]int{}
	for _, other := range st.Users {
		if other != nil && other.ReferrerID != 0 {
			invitedByUser[other.ReferrerID]++
		}
	}
	users := make([]map[string]any, 0, len(st.Users))
	for _, u := range st.Users {
		if u == nil {
			continue
		}
		subs := subsByUser[u.ID]
		orders, spent := 0, int64(0)
		if agg := ordersByUser[u.ID]; agg != nil {
			orders, spent = agg.count, agg.spent
		}
		invited := invitedByUser[u.ID]
		users = append(users, map[string]any{
			"id": u.ID, "username": u.Username, "lang": u.Lang,
			"wallet_balance": u.WalletBalance, "referrer_id": u.ReferrerID,
			"ref_code": u.RefCode, "blocked": st.BlockedUsers[strconv.FormatInt(u.ID, 10)],
			"first_seen_at": u.FirstSeenAt, "updated_at": u.UpdatedAt,
			"rules_accepted": u.RulesAcceptedAt > 0,
			"subs":           subs, "orders": orders, "spent": spent, "invited": invited,
		})
	}
	sort.Slice(users, func(i, j int) bool {
		return users[i]["updated_at"].(int64) > users[j]["updated_at"].(int64)
	})

	orders := make([]*salesBotOrder, 0, len(st.Orders))
	for _, o := range st.Orders {
		if o == nil {
			continue
		}
		cp := *o
		// The receipt image itself never rides the panel view;
		// has_receipt (below) is the flag, the receipt endpoint
		// streams the bytes.
		cp.HasReceipt = o.ReceiptData != "" || o.ReceiptFileID != ""
		cp.ReceiptData = ""
		orders = append(orders, &cp)
	}
	sort.Slice(orders, func(i, j int) bool { return orders[i].CreatedAt > orders[j].CreatedAt })
	if len(orders) > 300 {
		orders = orders[:300]
	}

	coupons := make([]*salesCoupon, 0, len(st.Coupons))
	for _, c := range st.Coupons {
		coupons = append(coupons, c)
	}
	sort.Slice(coupons, func(i, j int) bool { return coupons[i].CreatedAt > coupons[j].CreatedAt })

	tickets := make([]*salesTicket, 0, len(st.Tickets))
	for _, t := range st.Tickets {
		tickets = append(tickets, t)
	}
	sort.Slice(tickets, func(i, j int) bool { return tickets[i].UpdatedAt > tickets[j].UpdatedAt })

	txns := st.WalletTxns
	if len(txns) > 200 {
		txns = txns[len(txns)-200:]
	}
	// newest first for the panel
	txnsView := make([]salesWalletTxn, 0, len(txns))
	for i := len(txns) - 1; i >= 0; i-- {
		txnsView = append(txnsView, txns[i])
	}

	now := time.Now().Unix()
	statsFor := func(since int64) map[string]any {
		var sales, renewals, trials int
		var revenue int64
		buyers := map[int64]bool{}
		for _, o := range st.Orders {
			if o.CreatedAt < since || o.Status != "approved" {
				continue
			}
			sales++
			revenue += o.Price
			buyers[o.TelegramUserID] = true
			if o.Kind == "renewal" {
				renewals++
			}
		}
		for _, tc := range st.TrialClaims {
			if tc.CreatedAt >= since {
				trials++
			}
		}
		usersIn := 0
		for _, u := range st.Users {
			if u != nil && u.FirstSeenAt >= since {
				usersIn++
			}
		}
		conv := 0.0
		if usersIn > 0 {
			conv = float64(len(buyers)) * 100 / float64(usersIn)
		}
		avg := int64(0)
		if sales > 0 {
			avg = revenue / int64(sales)
		}
		return map[string]any{
			"users": usersIn, "buyers": len(buyers), "trials": trials,
			"sales": sales, "revenue": revenue, "renewals": renewals,
			"conversion_percent": conv, "avg_purchase": avg,
			"forecast_month": revenue * 30 / max64(1, (now-since)/86400),
		}
	}
	_ = now

	var walletTotal int64
	for _, u := range st.Users {
		if u != nil {
			walletTotal += u.WalletBalance
		}
	}
	pending, approved, openTickets := 0, 0, 0
	var revenue int64
	for _, o := range st.Orders {
		switch o.Status {
		case "pending", "awaiting_payment", "provisioning":
			pending++
		case "approved":
			approved++
			revenue += o.Price
		}
	}
	for _, t := range st.Tickets {
		if t.Status == "open" {
			openTickets++
		}
	}

	// Round 34: a reseller scope never sees master PAYG prices
	// or the other tenants.
	var payg any
	resellers := []map[string]any{}
	if ws.salesScope == "" {
		payg = ws.loadPaygSettings()
	}
	if ws.salesScope == "" && ws.db != nil {
		if list, err := ws.db.ListResellers(); err == nil {
			for _, r := range list {
				resellers = append(resellers, map[string]any{
					"id": r.ID, "username": r.Username, "name": r.Name,
					"brand_name": r.BrandName, "enabled": r.Enabled,
				})
			}
		}
	}

	// One runtime over the already-loaded state (round 9):
	// newSalesBotRuntime here reloaded (decrypted) the whole
	// state blob twice more per panel view.
	rt := &salesBotRuntime{ws: ws, ctx: context.Background(), bot: bot, state: st, now: now}
	return map[string]any{
		"bot":           ws.botView(bot),
		"shop":          shopView,
		"gateways":      gateways,
		"users":         users,
		"orders":        orders,
		"coupons":       coupons,
		"tickets":       tickets,
		"wallet_txns":   txnsView,
		"payg":          payg,
		"resellers":     resellers,
		"public_origin": scopedPublicOrigin(ws),
		"miniapp_url":   scopedMiniAppURL(ws, rt),
		"summary": map[string]any{
			"pending": pending, "approved": approved, "revenue": revenue,
			"users": len(st.Users), "open_tickets": openTickets,
			"wallet_total": walletTotal, "coupons": len(st.Coupons),
			"broadcast_recipients": len(rt.admBroadcastRecipients()),
		},
		"stats": map[string]any{
			"all":   statsFor(0),
			"hour":  statsFor(now - 3600),
			"today": statsFor(now - 86400),
			"yesterday": func() map[string]any {
				// yesterday = last 48h minus last 24h, approximated from
				// the two windows the panel shows side by side.
				a, b := statsFor(now-2*86400), statsFor(now-86400)
				out := map[string]any{}
				for k, v := range a {
					switch av := v.(type) {
					case int:
						out[k] = av - b[k].(int)
					case int64:
						out[k] = av - b[k].(int64)
					default:
						out[k] = v
					}
				}
				return out
			}(),
			"month":      statsFor(now - 30*86400),
			"prev_month": statsFor(now - 60*86400),
		},
	}
}

type panelActionError struct {
	status int
	msg    string
}

func (e *panelActionError) Error() string { return e.msg }
func panelErr(status int, msg string) error {
	return &panelActionError{status: status, msg: msg}
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

type salesPanelAction struct {
	Action string          `json:"action"`
	Data   json.RawMessage `json:"data"`
	// primaryAdmin is set by the HTTP entry point from the
	// caller's real identity (primary panel session / master
	// API key), never from the request body. Extra panel
	// admins, resellers and scoped API keys leave it false
	// (round 79): order_decide below must not borrow the
	// synthetic main-admin identity decideOrder runs under.
	primaryAdmin bool
}

func (ws *WebServer) handleSalesPanel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		ws.salesBotMu.Lock()
		view := ws.salesPanelView()
		ws.salesBotMu.Unlock()
		_ = json.NewEncoder(w).Encode(view)
	case http.MethodPost:
		var req salesPanelAction
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSalesPanelBody)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		// Round 75: whole-bot backup export/restore is a
		// sensitive action (export carries the full shop
		// config, restore overwrites plans/shop/coupons), so
		// it takes the same session reauth as the public
		// management routes. The React page already prompts
		// and sends current_password/code in data; the
		// backend used to ignore them, so a stolen session
		// alone could export or overwrite the bot. No/wrong
		// password = 401 before anything runs or changes.
		if req.Action == "backup_export" ||
			req.Action == "backup_restore" {
			var creds struct {
				CurrentPassword string `json:"current_password"`
				Code            string `json:"code"`
			}
			_ = json.Unmarshal(req.Data, &creds)
			if creds.CurrentPassword == "" {
				creds.CurrentPassword = r.Header.Get("X-Current-Password")
			}
			if creds.Code == "" {
				creds.Code = r.Header.Get("X-TOTP-Code")
			}
			ident := &pubIdentity{
				Session:  true,
				Username: ws.sessionIdentity(r).Username,
			}
			if !ws.requireSessionReauth(w, r, ident,
				creds.CurrentPassword, creds.Code,
				"export or restore the sales bot backup") {
				return
			}
		}
		req.primaryAdmin = ws.sessionIdentity(r).Primary
		var result any
		var err error
		var view map[string]any
		ws.runSalesPass(r.Context(), func() {
			result, err = ws.salesPanelDo(r.Context(), req)
			if err == nil {
				view = ws.salesPanelView()
			}
		})
		if err != nil {
			status := http.StatusBadRequest
			if pe, ok := err.(*panelActionError); ok {
				status = pe.status
			}
			httpx.WriteJSONError(w, status, err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": result, "panel": view})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

// handleSalesPanelExport streams orders as CSV (stats page export).
func (ws *WebServer) handleSalesPanelExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	ws.salesBotMu.Lock()
	st := ws.loadSalesBotState()
	ws.salesBotMu.Unlock()
	orders := make([]*salesBotOrder, 0, len(st.Orders))
	for _, o := range st.Orders {
		orders = append(orders, o)
	}
	sort.Slice(orders, func(i, j int) bool { return orders[i].CreatedAt > orders[j].CreatedAt })
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="rmd-sales-orders.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "kind", "telegram_user_id", "username", "plan_id", "price_toman", "days", "quota_gb", "pay_method", "gateway", "status", "created_at"})
	for _, o := range orders {
		_ = cw.Write([]string{csvSafe(o.ID), csvSafe(o.Kind), strconv.FormatInt(o.TelegramUserID, 10), csvSafe(o.Username), csvSafe(o.PlanID),
			strconv.FormatInt(o.Price, 10), strconv.Itoa(o.Days), strconv.FormatFloat(o.QuotaGB, 'f', -1, 64),
			csvSafe(o.PayMethod), csvSafe(o.GatewayID), csvSafe(o.Status), time.Unix(o.CreatedAt, 0).Format(time.RFC3339)})
	}
	cw.Flush()
}

// handleSalesPanelReceipt streams one order's receipt photo/document
// to the authenticated web panel. The order must belong to this
// panel's sales scope (the state loaded here is scope-keyed), the
// bot token never leaves the server, and Telegram/file errors come
// back as a clear Persian message instead of a broken image.
func (ws *WebServer) handleSalesPanelReceipt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	orderID := strings.TrimSpace(r.URL.Query().Get("order"))
	ws.salesBotMu.Lock()
	st := ws.loadSalesBotState()
	bot := ws.loadSalesBot()
	ws.salesBotMu.Unlock()
	ws.serveSalesReceipt(w, r, st.Orders[orderID], bot)
}

// serveSalesReceipt streams one order's receipt (web upload or
// Telegram file). The caller resolved the order in its scope.
func (ws *WebServer) serveSalesReceipt(w http.ResponseWriter, r *http.Request, order *salesBotOrder, bot salesBotSettings) {
	ok := order != nil
	if ok && order != nil && order.ReceiptData != "" {
		// Web-uploaded receipt (round 34): stream the stored
		// image; no Telegram round-trip.
		if validated, err := validateImageDataURL(order.ReceiptData, maxReceiptBytes); err == nil {
			kind, b64, _ := strings.Cut(strings.TrimPrefix(validated, "data:image/"), ";base64,")
			if data, err := base64.StdEncoding.DecodeString(b64); err == nil {
				writeReceiptResponse(w, data, "image/"+kind)
				return
			}
		}
	}
	if !ok || order == nil || order.ReceiptFileID == "" {
		httpx.WriteJSONError(w, http.StatusNotFound,
			"برای این سفارش عکس رسیدی ثبت نشده است.")
		return
	}
	if strings.TrimSpace(bot.Token) == "" {
		httpx.WriteJSONError(w, http.StatusBadGateway,
			"توکن ربات تنظیم نشده است؛ عکس رسید قابل دریافت نیست.")
		return
	}
	var file struct {
		FilePath string `json:"file_path"`
	}
	if err := ws.telegramCall(r.Context(), bot.Token, "getFile",
		map[string]any{"file_id": order.ReceiptFileID}, &file); err != nil || file.FilePath == "" {
		httpx.WriteJSONError(w, http.StatusBadGateway,
			"عکس رسید از تلگرام دریافت نشد؛ چند لحظه صبر کنید و دوباره تلاش کنید. رسید در صف سفارش‌ها هست و از دکمه «مشاهده رسید» در ربات هم دیده می‌شود.")
		return
	}
	base := ws.telegramAPIBase
	if base == "" {
		base = "https://api.telegram.org"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimRight(base, "/")+"/file/bot"+bot.Token+"/"+file.FilePath, nil)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusBadGateway, "عکس رسید قابل دریافت نیست.")
		return
	}
	client := ws.telegramHTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		httpx.WriteJSONError(w, http.StatusBadGateway,
			"عکس رسید از تلگرام دریافت نشد؛ چند لحظه صبر کنید و دوباره تلاش کنید.")
		return
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (20<<20)+1))
	if err != nil || len(raw) == 0 {
		httpx.WriteJSONError(w, http.StatusBadGateway, "عکس رسید قابل خواندن نیست.")
		return
	}
	if len(raw) > 20<<20 {
		httpx.WriteJSONError(w, http.StatusBadGateway,
			"فایل رسید بیش از حد بزرگ است؛ رسید را از داخل ربات ببینید.")
		return
	}
	// Round 59 (stored XSS): the receipt bytes are buyer-supplied
	// and this response lives in the panel origin, where the
	// admin token sits in localStorage. Only a verified
	// PNG/JPEG/WebP image is served inline; anything else (an
	// HTML/SVG document a buyer sent as a "receipt", a PDF, ...)
	// goes out as an opaque attachment so it can never execute
	// as a panel page. The declared Telegram MIME type is not
	// trusted here — the bytes decide.
	if contentType, err := validateReceiptImageBytes(raw); err == nil {
		writeReceiptResponse(w, raw, contentType)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="receipt.bin"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	_, _ = w.Write(raw)
}

// writeReceiptResponse serves a verified receipt image inline.
// nosniff plus a sandbox CSP keep even a polyglot image file
// from being reinterpreted as a document in the panel origin;
// neither header affects <img> rendering in the panel.
func writeReceiptResponse(w http.ResponseWriter, data []byte, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	_, _ = w.Write(data)
}

// csvSafe neutralises spreadsheet formula injection.
func csvSafe(v string) string {
	if v == "" {
		return v
	}
	// \v and \f are whitespace a spreadsheet may skip before a
	// formula trigger, and '|' / '%' are formula/DDE triggers
	// in their own right (round 22).
	trimmed := strings.TrimLeft(v, " \t\r\n\v\f")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@', '|', '%':
			return "'" + v
		}
	}
	switch v[0] {
	case '\t', '\r', '\v', '\f':
		return "'" + v
	}
	return v
}

func decodeInto(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		return fmt.Errorf("missing data")
	}
	return json.Unmarshal(raw, v)
}

// validateShopImages bounds the image payload of a shop save or a
// bot-backup restore: each image stays under the historical
// ~600 KiB, the section-banner count is capped (the panel has 15
// sections; 32 leaves headroom), and the total image bytes stay
// well inside the 16 MiB sales-panel body cap.
func validateShopImages(in salesShopConfig) error {
	const maxImageBytes = 900_000
	const maxSectionBanners = 32
	const maxTotalImageBytes = 14 << 20
	if len(in.SectionBanners) > maxSectionBanners {
		return fmt.Errorf("too many section banners (max %d)", maxSectionBanners)
	}
	total := 0
	for _, img := range []string{in.LogoData, in.PanelLogoData, in.BannerData} {
		if len(img) > maxImageBytes {
			return fmt.Errorf("image too large (max ~600 KiB)")
		}
		total += len(img)
	}
	for _, img := range in.SectionBanners {
		if len(img) > maxImageBytes {
			return fmt.Errorf("banner image too large (max ~600 KiB)")
		}
		total += len(img)
	}
	if total > maxTotalImageBytes {
		return fmt.Errorf("images too large in total (max %d MiB)", maxTotalImageBytes>>20)
	}
	return nil
}

// normalizeCouponForSave is the one coupon rule set, shared by
// coupon_save and backup_restore: code shape, kind, value range,
// non-negative counters/limits, and for gift codes (money) a
// total-use cap of at least 1 with per_user_limit forced to 1.
// It normalises in place; an error means reject, store nothing.
func normalizeCouponForSave(in *salesCoupon) error {
	in.Code = normalizeCouponCode(in.Code)
	if !couponCodeOK(in.Code) {
		return fmt.Errorf("code must be 3-32 chars A-Z 0-9 - _")
	}
	if in.Kind != "percent" && in.Kind != "fixed" && in.Kind != "gift" {
		return fmt.Errorf("unknown coupon kind")
	}
	if in.Value <= 0 || (in.Kind == "percent" && in.Value > 100) {
		return fmt.Errorf("invalid coupon value")
	}
	if in.MaxUses < 0 || in.PerUserLimit < 0 || in.UsedCount < 0 ||
		in.MinAmount < 0 || in.ExpiresAt < 0 || in.CreatedAt < 0 {
		return fmt.Errorf("invalid coupon limits")
	}
	for _, n := range in.UsedBy {
		if n < 0 {
			return fmt.Errorf("invalid coupon limits")
		}
	}
	// Round 84 caps + one max_uses contract everywhere:
	// percent/fixed 0 = unlimited, gift 0 -> 1 (never
	// unlimited money). Fixed/gift value and total gift
	// liability are capped so a typo cannot mint unbounded
	// discount/wallet credit.
	if in.MaxUses > 1000000 || in.PerUserLimit > 1000000 {
		return fmt.Errorf("coupon use limit too large (max 1000000; 0 = unlimited except gift)")
	}
	if in.Kind != "percent" && in.Value > paygMaxAmountToman {
		return fmt.Errorf("coupon value too large")
	}
	if in.MinAmount > paygMaxAmountToman {
		return fmt.Errorf("coupon min_amount too large")
	}
	if in.Kind == "gift" {
		// A gift code is money: never mint/restore an unlimited
		// one. Same rule as the bot admin flow.
		if in.MaxUses < 1 {
			in.MaxUses = 1
		}
		in.PerUserLimit = 1
		if in.Value > paygMaxAmountToman/int64(in.MaxUses) {
			return fmt.Errorf("gift code total liability too large")
		}
	}
	return nil
}

// validateShopConfigForSave is the shop-config rule set shared by
// save_shop and backup_restore: percent ranges, image bounds and
// extra_admins (positive Telegram ids, de-duplicated, capped so a
// restored list cannot grow the alert fan-out without bound).
// Caller preserves server-owned fields and calls ensure() first,
// exactly like save_shop always did.
func validateShopConfigForSave(in *salesShopConfig) error {
	if in.ReferralPercent < 0 || in.ReferralPercent > 100 ||
		in.CampaignPercent < 0 || in.CampaignPercent > 100 ||
		in.FirstBuyPercent < 0 || in.FirstBuyPercent > 100 ||
		in.CardCashbackPercent < 0 || in.CardCashbackPercent > 100 {
		return fmt.Errorf("percent out of range")
	}
	// Round 84: campaign window + title cap, panel-trial
	// duration range (0 = disabled).
	if utf8.RuneCountInString(strings.TrimSpace(in.CampaignTitle)) > 80 {
		return fmt.Errorf("campaign title too long (max 80)")
	}
	in.CampaignTitle = strings.TrimSpace(in.CampaignTitle)
	if in.CampaignStartsAt < 0 || in.CampaignEndsAt < 0 ||
		(in.CampaignStartsAt > 0 && in.CampaignEndsAt > 0 &&
			in.CampaignStartsAt >= in.CampaignEndsAt) {
		return fmt.Errorf("campaign window invalid (starts must be before ends)")
	}
	if in.PanelTrialDays != nil &&
		(*in.PanelTrialDays < 0 || *in.PanelTrialDays > 36500) {
		return fmt.Errorf("panel trial days out of range (0 = disabled)")
	}
	if in.PanelTrialCap < 0 || in.PanelTrialCap > maxPanelMaxUsers {
		return fmt.Errorf("panel trial user cap out of range")
	}
	if len(in.ExtraAdmins) > 1000 {
		return fmt.Errorf("too many extra admins (max 1000)")
	}
	seen := map[int64]bool{}
	admins := in.ExtraAdmins[:0]
	for _, id := range in.ExtraAdmins {
		if id <= 0 {
			return fmt.Errorf("extra admin id must be positive")
		}
		if !seen[id] {
			seen[id] = true
			admins = append(admins, id)
		}
	}
	in.ExtraAdmins = admins
	// Round 78: collection caps at host-panel parity
	// (normalize_bot_config truncates there; here a save that
	// exceeds them is refused with a clear error instead of
	// storing an unbounded shop record every bot pass loads).
	// Join channels 10, ticket departments 10 (name 40),
	// education 30 (title 80, body 3000), custom texts 8000
	// each; custom buttons have no host twin, capped at 20
	// (label 80, url 500, text 3000).
	if len(in.JoinChannels) > 10 {
		return fmt.Errorf("too many join channels (max 10)")
	}
	for _, ch := range in.JoinChannels {
		if utf8.RuneCountInString(ch.Chat) > 200 ||
			utf8.RuneCountInString(ch.Title) > 80 ||
			utf8.RuneCountInString(ch.Link) > 500 {
			return fmt.Errorf("join channel fields too long")
		}
	}
	if len(in.TicketDepartments) > 10 {
		return fmt.Errorf("too many ticket departments (max 10)")
	}
	deps := in.TicketDepartments[:0]
	seenDeps := map[string]bool{}
	for _, d := range in.TicketDepartments {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if utf8.RuneCountInString(d) > 40 {
			return fmt.Errorf("ticket department name too long (max 40)")
		}
		if !seenDeps[d] {
			seenDeps[d] = true
			deps = append(deps, d)
		}
	}
	in.TicketDepartments = deps
	if len(in.Education) > 30 {
		return fmt.Errorf("too many education items (max 30)")
	}
	for _, item := range in.Education {
		if utf8.RuneCountInString(item.Title) > 80 ||
			utf8.RuneCountInString(item.Body) > 3000 {
			return fmt.Errorf("education item too long (title max 80, body max 3000)")
		}
	}
	if len(in.CustomButtons) > 20 {
		return fmt.Errorf("too many custom buttons (max 20)")
	}
	for _, b := range in.CustomButtons {
		if utf8.RuneCountInString(b.Label) > 80 ||
			utf8.RuneCountInString(b.URL) > 500 ||
			utf8.RuneCountInString(b.Text) > 3000 {
			return fmt.Errorf("custom button fields too long (label max 80, url max 500, text max 3000)")
		}
	}
	if len(in.Texts) > 128 {
		return fmt.Errorf("too many custom texts (max 128)")
	}
	for k, v := range in.Texts {
		if len(k) > 64 || utf8.RuneCountInString(v) > 8000 {
			return fmt.Errorf("custom text %q too long (max 8000)", k)
		}
	}
	return validateShopImages(*in)
}

// maxJoinLiveTestsPerSave bounds the live Telegram tests one
// save_shop / backup_restore / join_test performs (round 78).
// The tests run under salesBotMu, so an unbounded sequential
// fan-out (2 calls x 15s timeout each) froze the whole bot;
// the channel cap is 10 and the batch below runs concurrently
// under one shared deadline, so the lock is held for seconds,
// not minutes.
const maxJoinLiveTestsPerSave = 10

type joinTestResult struct {
	chat   string
	ok     bool
	detail string
}

// testJoinChannelsBatch live-tests channels concurrently with a
// single getMe and one shared 20s deadline.
func (rt *salesBotRuntime) testJoinChannelsBatch(channels []salesJoinChannel) []joinTestResult {
	results := make([]joinTestResult, len(channels))
	if len(channels) == 0 {
		return results
	}
	if strings.TrimSpace(rt.bot.Token) == "" {
		for i, ch := range channels {
			results[i] = joinTestResult{ch.Chat, false,
				"توکن ربات تنظیم نشده است؛ اول ربات را وصل کنید. / Bot token is not set; connect the bot first."}
		}
		return results
	}
	ctx, cancel := context.WithTimeout(rt.ctx, 20*time.Second)
	defer cancel()
	oldCtx := rt.ctx
	rt.ctx = ctx
	defer func() { rt.ctx = oldCtx }()
	var me struct {
		ID int64 `json:"id"`
	}
	if err := rt.ws.telegramCall(ctx, rt.bot.Token, "getMe", map[string]any{}, &me); err != nil {
		for i, ch := range channels {
			results[i] = joinTestResult{ch.Chat, false,
				"ارتباط با تلگرام برقرار نشد: " + err.Error() +
					" / Telegram unreachable: " + err.Error()}
		}
		return results
	}
	var wg sync.WaitGroup
	for i, ch := range channels {
		wg.Add(1)
		go func(i int, ch salesJoinChannel) {
			defer wg.Done()
			if _, err := normalizeJoinChat(ch.Chat); err != nil {
				results[i] = joinTestResult{ch.Chat, false,
					"شناسه کانال معتبر نیست: " + err.Error() +
						" / Invalid channel reference: " + err.Error()}
				return
			}
			res := rt.checkChannelMember(ch.Chat, me.ID)
			switch {
			case res.checkFailed:
				results[i] = joinTestResult{ch.Chat, false,
					joinFailureText("fa", res.reason) + " (" + res.detail + ")"}
			case !res.member:
				results[i] = joinTestResult{ch.Chat, false,
					"ربات عضو/ادمین این کانال نیست؛ ربات را در کانال ادمین کنید و دوباره تست بگیرید. / The bot is not a member/admin of this channel; make it an admin and test again. (status: " + res.status + ")"}
			case res.status != "administrator" && res.status != "creator":
				results[i] = joinTestResult{ch.Chat, false,
					"ربات در کانال عضو است ولی ادمین نیست؛ برای بررسی عضویت خریداران باید ادمین کانال باشد. / The bot is in the channel but not an admin; it must be an admin to check buyers' membership. (status: " + res.status + ")"}
			default:
				results[i] = joinTestResult{ch.Chat, true,
					"ربات ادمین کانال است و بررسی عضویت کار می‌کند. / Bot is a channel admin; membership checks work. (" + res.status + ")"}
			}
		}(i, ch)
	}
	wg.Wait()
	return results
}

// validateJoinChannelsForSave canonicalises join channels and
// live-tests new/changed ones (bot must resolve + be admin),
// shared by save_shop and backup_restore. Unchanged channels are
// not re-tested, so an unrelated save/restore is never blocked by
// a Telegram outage.
func validateJoinChannelsForSave(rt *salesBotRuntime, existing []salesJoinChannel, in *salesShopConfig) error {
	existingJoin := map[string]bool{}
	for _, ch := range existing {
		if canonical, err := normalizeJoinChat(ch.Chat); err == nil {
			existingJoin[strings.ToLower(canonical)] = true
		}
	}
	// Canonicalise + de-duplicate first (host parity), then
	// live-test only the new ones, capped per save.
	seen := map[string]bool{}
	deduped := in.JoinChannels[:0]
	var toTest []salesJoinChannel
	for i := range in.JoinChannels {
		canonical, err := normalizeJoinChat(in.JoinChannels[i].Chat)
		if err != nil {
			return fmt.Errorf("کانال اجباری «%s» معتبر نیست: %s — شناسه عددی کانال (مثل -1001234567890) یا یوزرنیم (@name) وارد کنید و ربات را ادمین کانال کنید.", in.JoinChannels[i].Chat, err.Error())
		}
		in.JoinChannels[i].Chat = canonical
		key := strings.ToLower(canonical)
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, in.JoinChannels[i])
		if !existingJoin[key] {
			toTest = append(toTest, in.JoinChannels[i])
		}
	}
	in.JoinChannels = deduped
	if len(toTest) > maxJoinLiveTestsPerSave {
		return fmt.Errorf("در هر ذخیره حداکثر %d کانال اجباری تازه تست می‌شود؛ کانال‌ها را در چند مرحله اضافه کنید.", maxJoinLiveTestsPerSave)
	}
	for _, res := range rt.testJoinChannelsBatch(toTest) {
		if !res.ok {
			return fmt.Errorf("کانال اجباری «%s» ذخیره نشد: %s", res.chat, res.detail)
		}
	}
	return nil
}

// Scheduled-broadcast caps (round 59, host-panel parity): the
// delay is at most 60 days and the text at most 3000 characters,
// and the number of still-pending scheduled broadcasts is
// bounded so the shop record cannot grow without limit. Without
// the delay cap a huge delay_hours overflowed SendAt int64 into
// the past and the "scheduled" message went out immediately.
const (
	maxBroadcastDelayHours = 24 * 60
	maxBroadcastTextRunes  = 3000
	maxPendingScheduled    = 100
)

// sendHTMLDirect sends NOW, bypassing the deferred send queue
// (round 78). Panel actions run inside runSalesPass, where
// sendHTML only queues and a flush failure is logged after the
// response — so ticket_reply/close and wallet_adjust reported
// success even when Telegram refused the notice. These three
// send directly (one call, telegramCall's own timeout) and
// report delivered honestly; the state change itself is already
// saved and is not rolled back (host parity for close/wallet;
// for a reply the saved message stays visible in the panel).
func (rt *salesBotRuntime) sendHTMLDirect(chatID int64, text string, keyboard any) error {
	queue := rt.sendQueue
	rt.sendQueue = nil
	defer func() { rt.sendQueue = queue }()
	return rt.sendHTML(chatID, text, keyboard)
}

// salesPanelDo runs one panel action. Caller holds salesBotMu.
func (ws *WebServer) salesPanelDo(ctx context.Context, req salesPanelAction) (any, error) {
	bot, err := ws.loadSalesBotErr()
	if err != nil {
		return nil, panelErr(http.StatusInternalServerError, "bot settings could not be read")
	}
	rt := ws.newSalesBotRuntime(ctx, bot)
	if rt.state.loadErr != nil {
		return nil, panelErr(http.StatusInternalServerError, "bot state could not be read")
	}
	rt.panelAdmin = true
	st := rt.state
	shop := rt.shop()

	save := func() error { return rt.saveState() }

	// Round 34: in a reseller scope the master-only actions are
	// refused here too (defense in depth behind the reseller
	// endpoint allowlist) — PAYG prices, panel-wallet bulk
	// charges, reports and whole-bot backup/restore are the
	// master's, never a tenant's.
	if ws.salesScope != "" {
		switch req.Action {
		case "save_payg", "report_now", "backup_export", "backup_restore":
			return nil, panelErr(http.StatusForbidden,
				"این بخش فقط برای مدیر اصلی است")
		}
	}

	switch req.Action {
	case "save_plans":
		// The bot's own plan catalogue (round 34: the reseller
		// web panel edits plans like the host panel). Validated
		// against the plans this scope may sell; an empty list
		// in a reseller scope means "inherit the master's".
		var in struct {
			Plans []service.SalesPlan `json:"plans"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		allowed, _ := ws.allowedPlans()
		if ws.salesScope != "" {
			// Round 78: nil = legacy unrestricted, [] = no plan
			// may be saved; a vanished reseller record must not
			// fall back to the master set (fail-open).
			if r, err := ws.db.GetReseller(ws.salesScope); err == nil && r != nil {
				allowed = r.AllowedPlans
			} else {
				allowed = []string{}
			}
		}
		plans, err := service.ValidateSalesPlans(in.Plans, allowed)
		if err != nil {
			return nil, err
		}
		if ws.salesScope != "" && len(plans) == 0 {
			if err := ws.db.MutateReseller(ws.salesScope, func(fresh *database.Reseller) error {
				fresh.BotPlansJSON = ""
				fresh.UpdatedAt = rt.now
				return nil
			}); err != nil {
				return nil, err
			}
			return map[string]any{"saved": true, "inherited": true}, nil
		}
		bot.Plans = plans
		bot.PlansUpdatedAt = rt.now
		if err := ws.saveSalesBot(bot); err != nil {
			return nil, err
		}
		return map[string]any{"saved": true, "plans": len(plans)}, nil

	case "save_shop":
		// Whole extended shop config from a settings page. Gateway
		// secrets never ride this payload (edited via save_gateway),
		// so the stored gateways are preserved.
		var in salesShopConfig
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		in.Gateways = shop.Gateways
		// Server-owned fields never come from the client payload.
		in.Scheduled = shop.Scheduled
		in.LastDailyReportAt = shop.LastDailyReportAt
		in.LastCapAlertAt = shop.LastCapAlertAt
		in.BulkRuns = shop.BulkRuns
		if ws.salesScope != "" {
			// Master-only shop fields keep their stored values
			// in a reseller scope (round 34).
			in.PausePanel = shop.PausePanel
			in.PanelTrialDays = shop.PanelTrialDays
			in.PanelTrialCap = shop.PanelTrialCap
		}
		in.ensure()
		if err := validateShopConfigForSave(&in); err != nil {
			return nil, err
		}
		// Join channels are validated and canonicalised at save
		// time, not discovered by a locked-out buyer.
		if err := validateJoinChannelsForSave(rt, shop.JoinChannels, &in); err != nil {
			return nil, err
		}
		st.Shop = in
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"saved": true}, nil

	case "save_gateway":
		var in struct {
			ID      string            `json:"id"`
			Enabled bool              `json:"enabled"`
			Fields  map[string]string `json:"fields"`
			Clear   []string          `json:"clear"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		def, ok := salesGatewayDefByID(in.ID)
		if !ok {
			return nil, fmt.Errorf("unknown gateway")
		}
		cfg := shop.Gateways[in.ID]
		if cfg == nil {
			cfg = &salesGatewayConfig{Fields: map[string]string{}}
			shop.Gateways[in.ID] = cfg
		}
		if cfg.Fields == nil {
			cfg.Fields = map[string]string{}
		}
		allowed := map[string]bool{}
		for _, f := range def.Fields {
			allowed[f.Name] = true
		}
		for k, v := range in.Fields {
			if !allowed[k] {
				continue
			}
			if strings.TrimSpace(v) == "" {
				continue // blank keeps the stored secret/value
			}
			cfg.Fields[k] = strings.TrimSpace(v)
		}
		for _, k := range in.Clear {
			delete(cfg.Fields, k)
		}
		setGatewayEnabled(cfg, in.Enabled, rt.now)
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"configured": cfg.configured(def)}, nil

	case "gateway_delete":
		// Round 84: remove a gateway config entirely (fields
		// + enabled flag). Deleting the last one stores an
		// empty set that sync mirrors as empty — the old
		// configs never resurrect on the next scope pass.
		var in struct {
			ID string `json:"id"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if _, ok := salesGatewayDefByID(in.ID); !ok {
			return nil, fmt.Errorf("unknown gateway")
		}
		delete(shop.Gateways, in.ID)
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"deleted": true, "id": in.ID}, nil

	case "save_payg":
		var in paygSettings
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if err := ws.savePaygSettings(in); err != nil {
			return nil, err
		}
		return map[string]any{"saved": true}, nil

	case "bulk_price":
		var in struct {
			Percent     int  `json:"percent"`
			EnabledOnly bool `json:"enabled_only"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if in.Percent < -90 || in.Percent > 500 {
			return nil, fmt.Errorf("percent out of range")
		}
		changed := 0
		for i := range bot.Plans {
			if in.EnabledOnly && !bot.Plans[i].Enabled {
				continue
			}
			// Round 78: an enabled plan never drops to price 0
			// (ValidateSalesPlans refuses enabled+free, and a
			// zero-price plan is unsellable); floor is 1.
			// changed counts only real price moves, so a
			// no-op reports changed=0 honestly.
			next := bot.Plans[i].Price * int64(100+in.Percent) / 100
			if bot.Plans[i].Enabled && next < 1 {
				next = 1
			}
			if next < 0 {
				next = 0
			}
			if next != bot.Plans[i].Price {
				bot.Plans[i].Price = next
				changed++
			}
		}
		bot.PlansUpdatedAt = rt.now
		if err := ws.saveSalesBot(bot); err != nil {
			return nil, err
		}
		return map[string]any{"changed": changed}, nil

	case "coupon_save":
		var in salesCoupon
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if err := normalizeCouponForSave(&in); err != nil {
			return nil, err
		}
		if old, ok := st.Coupons[in.Code]; ok {
			in.UsedCount, in.UsedBy, in.CreatedAt = old.UsedCount, old.UsedBy, old.CreatedAt
		} else {
			in.CreatedAt = rt.now
		}
		cp := in
		st.Coupons[in.Code] = &cp
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"code": in.Code}, nil

	case "coupon_delete":
		var in struct {
			Code string `json:"code"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if _, ok := st.Coupons[normalizeCouponCode(in.Code)]; !ok {
			return nil, panelErr(http.StatusNotFound, "coupon not found")
		}
		delete(st.Coupons, normalizeCouponCode(in.Code))
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"deleted": true}, nil

	case "wallet_adjust":
		var in struct {
			UserID         int64  `json:"user_id"`
			Delta          int64  `json:"delta"`
			IdempotencyKey string `json:"idempotency_key"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if in.UserID == 0 || in.Delta == 0 {
			return nil, fmt.Errorf("user_id and a non-zero delta are required")
		}
		// Round 71 idempotency: one key per confirmed adjust
		// intent, kept by the panel across a failed/lost
		// attempt. A replay returns the current balance
		// without moving money or re-notifying the user —
		// for debits too, not only credits. The key rides
		// the ledger as the admin_adjust order id, so the
		// record and the balance commit together. Optional
		// for older callers that send no key (they keep the
		// legacy non-idempotent behaviour).
		in.IdempotencyKey = strings.TrimSpace(in.IdempotencyKey)
		if len(in.IdempotencyKey) > 128 {
			return nil, fmt.Errorf("idempotency_key too long")
		}
		user, exists := st.Users[strconv.FormatInt(in.UserID, 10)]
		if !exists {
			return nil, panelErr(http.StatusNotFound, "user not found")
		}
		orderID := ""
		if in.IdempotencyKey != "" {
			orderID = "adjust:" + in.IdempotencyKey
			for _, txn := range st.WalletTxns {
				if txn.Kind != "admin_adjust" ||
					txn.OrderID != orderID {
					continue
				}
				if txn.TelegramUser != in.UserID ||
					txn.Delta != in.Delta {
					return nil, panelErr(http.StatusConflict,
						"idempotency_key was already used with different wallet_adjust parameters")
				}
				return map[string]any{
					"balance":  user.WalletBalance,
					"replayed": true,
				}, nil
			}
		}
		balance, ok := rt.walletMove(in.UserID, in.Delta, "admin_adjust", orderID)
		if !ok {
			return nil, fmt.Errorf("balance would go negative")
		}
		if err := save(); err != nil {
			return nil, err
		}
		lang := rt.langOf(in.UserID)
		delivered := rt.sendHTMLDirect(in.UserID, fmt.Sprintf(shopText(lang,
			"👛 موجودی کیف پول شما توسط مدیریت تغییر کرد.\nموجودی تازه: <b>%s</b>",
			"👛 Your wallet balance was adjusted by the admin.\nNew balance: <b>%s</b>"),
			sbFormatPrice(balance, lang)), inlineKeyboard(sbMainRow(lang))) == nil
		return map[string]any{"balance": balance, "delivered": delivered}, nil

	case "user_block":
		var in struct {
			UserID  int64 `json:"user_id"`
			Blocked bool  `json:"blocked"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if in.UserID == 0 {
			return nil, fmt.Errorf("user_id is required")
		}
		if _, exists := st.Users[strconv.FormatInt(in.UserID, 10)]; !exists {
			return nil, panelErr(http.StatusNotFound, "user not found")
		}
		if in.Blocked {
			st.BlockedUsers[strconv.FormatInt(in.UserID, 10)] = true
		} else {
			delete(st.BlockedUsers, strconv.FormatInt(in.UserID, 10))
		}
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"blocked": in.Blocked}, nil

	case "bulk_users":
		var in struct {
			Mode           string `json:"mode"` // bot|panel|smart
			Amount         int64  `json:"amount"`
			Days           int    `json:"days"`
			Confirm        bool   `json:"confirm"`
			IdempotencyKey string `json:"idempotency_key"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if !in.Confirm {
			return nil, fmt.Errorf("bulk action needs confirmation")
		}
		// Mandatory batch key: without it a crash/retry re-charged
		// every user. The key also seeds the deterministic per-user
		// order ids below.
		in.IdempotencyKey = strings.TrimSpace(in.IdempotencyKey)
		if in.IdempotencyKey == "" || len(in.IdempotencyKey) > 128 {
			return nil, fmt.Errorf("idempotency_key is required for bulk actions")
		}
		if in.Mode == "" {
			in.Mode = "bot"
		}
		if in.Mode != "bot" && in.Mode != "panel" && in.Mode != "smart" {
			return nil, fmt.Errorf("mode must be bot, panel or smart")
		}
		if ws.salesScope != "" && in.Mode != "bot" {
			// Panel/smart bulk credits panel wallets by Telegram
			// id across tenants — master only.
			return nil, panelErr(http.StatusForbidden,
				"شارژ همگانی کیف پول پنل فقط برای مدیر اصلی است")
		}
		if in.Amount < 0 || in.Amount > paygMaxAmountToman || in.Days < 0 || in.Days > 3650 {
			return nil, fmt.Errorf("amount/days out of range")
		}
		if in.Amount == 0 && in.Days == 0 {
			return nil, fmt.Errorf("nothing to do: amount and days are zero")
		}
		if shop.BulkRuns == nil {
			shop.BulkRuns = map[string]salesBulkRun{}
		}
		fpSum := sha256.Sum256([]byte(in.Mode + "|" +
			strconv.FormatInt(in.Amount, 10) + "|" + strconv.Itoa(in.Days)))
		fingerprint := hex.EncodeToString(fpSum[:])
		run, seen := shop.BulkRuns[in.IdempotencyKey]
		if seen && run.Fingerprint != "" && run.Fingerprint != fingerprint {
			return nil, panelErr(http.StatusConflict,
				"idempotency_key was already used with different bulk parameters")
		}
		if seen && run.Finished {
			return map[string]any{"charged": run.Charged, "extended": run.Extended,
				"failed":             len(run.FailedSubs) + len(run.FailedUsers),
				"failed_subs":        run.FailedSubs,
				"failed_subs_count":  len(run.FailedSubs),
				"failed_users":       run.FailedUsers,
				"failed_users_count": len(run.FailedUsers),
				"replayed":           true}, nil
		}
		if !seen {
			run = salesBulkRun{CreatedAt: rt.now, Fingerprint: fingerprint}
			shop.BulkRuns[in.IdempotencyKey] = run
			if err := save(); err != nil {
				return nil, err
			}
		} else if run.Fingerprint == "" {
			// Legacy run: adopt the fingerprint so a later replay
			// with different parameters conflicts from here on.
			run.Fingerprint = fingerprint
			shop.BulkRuns[in.IdempotencyKey] = run
			if err := save(); err != nil {
				return nil, err
			}
		}
		doneUsers := map[int64]bool{}
		for _, id := range run.DoneUsers {
			doneUsers[id] = true
		}
		doneSubs := map[string]bool{}
		for _, id := range run.DoneSubs {
			doneSubs[id] = true
		}
		failedSubs := map[string]bool{}
		for _, id := range run.FailedSubs {
			failedSubs[id] = true
		}
		failedUsers := map[int64]bool{}
		for _, id := range run.FailedUsers {
			failedUsers[id] = true
		}
		// clearFailedUser drops a user from FailedUsers once
		// their charge lands (or becomes an expected skip) on a
		// resume, mirroring the FailedSubs recovery below.
		clearFailedUser := func(id int64) {
			if !failedUsers[id] {
				return
			}
			delete(failedUsers, id)
			kept := run.FailedUsers[:0]
			for _, fid := range run.FailedUsers {
				if fid != id {
					kept = append(kept, fid)
				}
			}
			run.FailedUsers = kept
		}
		persistRun := func() error {
			shop.BulkRuns[in.IdempotencyKey] = run
			return save()
		}
		// Round 15: the journal persists in BATCHES, not after
		// every user/sub. The old per-user persistRun rewrote the
		// whole bot state (users, orders, tickets, ledger) under
		// salesBotMu for every single user — O(n^2) bytes and a
		// frozen bot for the whole charge. Crash safety does not
		// need per-user saves:
		//   - bot-wallet moves and the done-list live in the same
		//     state record, so an unsaved batch is simply redone
		//     on resume (balance and journal roll back together);
		//   - panel credits commit immediately and are idempotent
		//     by the deterministic order id, so redoing a batch
		//     never double-credits;
		//   - renewals stamp the batch marker on each client
		//     record (RenewClientsBulkOnce), so a resume never
		//     extends the same batch twice.
		const bulkPersistBatch = 50
		sincePersist := 0
		// Panel-credit webhook events batch with the journal
		// (round 15): emitting per credit rewrote the whole
		// outbox queue per user while the delivery worker lagged
		// behind the loop. Events flush at each batch boundary,
		// before the journal save, so a save failure cannot strand
		// a committed credit's event in memory.
		var panelEvents []pendingPublicEvent
		flushPanelEvents := func() {
			if len(panelEvents) > 0 {
				ws.emitPublicEvents(panelEvents)
				panelEvents = nil
			}
		}
		maybePersist := func() error {
			sincePersist++
			if sincePersist < bulkPersistBatch {
				return nil
			}
			sincePersist = 0
			flushPanelEvents()
			return persistRun()
		}
		if in.Amount > 0 {
			// Panel-owner lookup built once (the old helper listed
			// every reseller per user).
			var panelByTelegram map[string]string
			if in.Mode == "panel" || in.Mode == "smart" {
				panelByTelegram = map[string]string{}
				if resellers, err := ws.db.ListResellers(); err == nil {
					for _, r := range resellers {
						if r.TelegramUserID == "" {
							continue
						}
						if _, seen := panelByTelegram[r.TelegramUserID]; !seen {
							panelByTelegram[r.TelegramUserID] = r.ID
						}
					}
				}
			}
			for _, u := range st.Users {
				if u == nil || st.BlockedUsers[strconv.FormatInt(u.ID, 10)] || doneUsers[u.ID] {
					continue
				}
				orderID := "bulk:" + in.IdempotencyKey + ":" + strconv.FormatInt(u.ID, 10)
				chargedUser := false
				// Round 86: a charge that does not land is a
				// failure (FailedUsers, retried on resume), never
				// silently DoneUsers. panelSkip is the one
				// expected non-charge in panel mode: the user has
				// no panel wallet to charge (no panel at all, or a
				// manual panel), so they are done, not failed.
				chargeFailed := false
				panelSkip := false
				if in.Mode == "panel" || in.Mode == "smart" {
					if resellerID, ok := panelByTelegram[strconv.FormatInt(u.ID, 10)]; ok {
						wallet, credited, event, err := ws.creditResellerWalletPending(resellerID, in.Amount,
							"admin_adjust", orderID, time.Now().Unix(), "شارژ همگانی")
						// credited with an error means the credit
						// committed and only the re-read failed:
						// charged, and smart must not fall back to
						// a second bot-wallet charge.
						chargedUser = err == nil || credited
						if event != nil {
							panelEvents = append(panelEvents, *event)
						}
						if !chargedUser {
							switch {
							case wallet != nil && wallet.BillingMode == database.BillingManual:
								// Manual panel = no panel wallet:
								// expected skip in panel mode,
								// bot-wallet fallback in smart.
								panelSkip = in.Mode == "panel"
							case in.Mode == "panel":
								chargeFailed = true
							}
							// Smart mode falls back to the bot
							// wallet below for any panel failure.
						}
					} else if in.Mode == "panel" {
						panelSkip = true
					}
					if panelSkip {
						clearFailedUser(u.ID)
						run.DoneUsers = append(run.DoneUsers, u.ID)
						doneUsers[u.ID] = true
						if err := maybePersist(); err != nil {
							return nil, err
						}
						continue
					}
				}
				if !chargedUser && !chargeFailed {
					if _, ok := rt.walletMove(u.ID, in.Amount, "admin_adjust", orderID); ok {
						chargedUser = true
					} else {
						chargeFailed = true
					}
				}
				if chargedUser {
					run.Charged++
					clearFailedUser(u.ID)
					run.DoneUsers = append(run.DoneUsers, u.ID)
					doneUsers[u.ID] = true
				} else if !failedUsers[u.ID] {
					run.FailedUsers = append(run.FailedUsers, u.ID)
					failedUsers[u.ID] = true
				}
				if err := maybePersist(); err != nil {
					return nil, err
				}
			}
			flushPanelEvents()
			if err := persistRun(); err != nil {
				return nil, err
			}
			sincePersist = 0
		}
		if in.Days > 0 && ws.clients != nil {
			seenSub := map[string]bool{}
			var subIDs []string
			for _, sub := range st.Subscriptions {
				// Round 37: bulk renewal must not resurrect a
				// blocked buyer's disabled subscription.
				if sub.PanelClientID == "" || seenSub[sub.PanelClientID] || doneSubs[sub.PanelClientID] ||
					st.BlockedUsers[strconv.FormatInt(sub.TelegramUserID, 10)] {
					continue
				}
				seenSub[sub.PanelClientID] = true
				subIDs = append(subIDs, sub.PanelClientID)
			}
			// Round 52: reseller-scope bulk renewal settles billing
			// first and never extends a user past the panel term;
			// an already-ended term refuses instead of minting
			// dead-but-extended users (host parity).
			var bulkCapAt int64
			if ws.salesScope != "" {
				now := time.Now().Unix()
				if err := ws.settleResellerBilling(ws.salesScope, now); err != nil {
					return nil, err
				}
				if reseller, err := ws.db.GetReseller(ws.salesScope); err == nil && reseller != nil {
					bulkCapAt = ws.resellerClientExpiryCap(reseller, now)
				}
				if bulkCapAt > 0 && bulkCapAt <= now {
					return nil, panelErr(http.StatusBadRequest,
						"مدت پنل شما تمام شده است؛ برای تمدید کاربر اول پنل را تمدید کنید")
				}
			}
			bulkSum := sha256.Sum256([]byte(in.IdempotencyKey))
			bulkID := hex.EncodeToString(bulkSum[:8])
			for start := 0; start < len(subIDs); start += bulkPersistBatch {
				chunk := subIDs[start:min(start+bulkPersistBatch, len(subIDs))]
				var renewed []*database.Client
				var failed map[string]bool
				if bulkCapAt > 0 {
					renewed, failed = ws.clients.RenewClientsBulkOnceCapped(chunk, in.Days, in.IdempotencyKey, bulkCapAt)
				} else {
					renewed, failed = ws.clients.RenewClientsBulkOnce(chunk, in.Days, in.IdempotencyKey)
				}
				run.Extended += len(renewed)
				// Round 80: a failed renewal is NOT done — it
				// lands in FailedSubs (never DoneSubs) so a
				// resume with the same key retries it, and a
				// later success moves it to DoneSubs.
				for _, id := range chunk {
					if failed[id] {
						if !failedSubs[id] {
							run.FailedSubs = append(run.FailedSubs, id)
							failedSubs[id] = true
						}
						continue
					}
					if failedSubs[id] {
						delete(failedSubs, id)
						kept := run.FailedSubs[:0]
						for _, fid := range run.FailedSubs {
							if fid != id {
								kept = append(kept, fid)
							}
						}
						run.FailedSubs = kept
					}
					run.DoneSubs = append(run.DoneSubs, id)
					doneSubs[id] = true
				}
				// Announce before the journal save: a crash in
				// between replays this chunk on resume (markers
				// prevent a double extension) and re-emits with
				// the same bulk_id, so receivers can dedupe.
				if len(renewed) > 0 {
					events := make([]pendingPublicEvent, 0, len(renewed))
					for _, c := range renewed {
						var expires int64
						if !c.ExpiresAt.IsZero() {
							expires = c.ExpiresAt.Unix()
						}
						events = append(events, pendingPublicEvent{
							event: "client.renewed",
							data: map[string]any{
								"id": c.ID, "name": c.Name, "days": in.Days,
								"enabled": c.Enabled, "owner_reseller_id": c.OwnerResellerID,
								"expires_at": expires, "bulk_id": bulkID,
							},
						})
					}
					ws.emitPublicEvents(events)
				}
				if err := persistRun(); err != nil {
					return nil, err
				}
			}
		}
		// Round 80/86: unfinished while failures remain (failed
		// renewals or failed charges), so the same idempotency
		// key resumes and retries them instead of replaying a
		// fake-complete result.
		run.Finished = len(run.FailedSubs) == 0 && len(run.FailedUsers) == 0
		if len(shop.BulkRuns) > 100 {
			var oldest string
			var oldestAt int64 = 1 << 62
			for k, v := range shop.BulkRuns {
				if k != in.IdempotencyKey && v.Finished && v.CreatedAt < oldestAt {
					oldest, oldestAt = k, v.CreatedAt
				}
			}
			if oldest != "" {
				delete(shop.BulkRuns, oldest)
			}
		}
		if err := persistRun(); err != nil {
			return nil, err
		}
		return map[string]any{"charged": run.Charged, "extended": run.Extended,
			"failed":             len(run.FailedSubs) + len(run.FailedUsers),
			"failed_subs":        run.FailedSubs,
			"failed_subs_count":  len(run.FailedSubs),
			"failed_users":       run.FailedUsers,
			"failed_users_count": len(run.FailedUsers)}, nil

	case "ticket_reply":
		var in struct {
			ID   int64  `json:"id"`
			Text string `json:"text"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		t, ok := st.Tickets[strconv.FormatInt(in.ID, 10)]
		if !ok {
			return nil, panelErr(http.StatusNotFound, "ticket not found")
		}
		if strings.TrimSpace(in.Text) == "" {
			return nil, fmt.Errorf("ticket text missing")
		}
		if t.Status == "closed" {
			return nil, panelErr(http.StatusConflict, "ticket is closed")
		}
		if err := appendTicketMessage(t, "admin", strings.TrimSpace(in.Text), rt.now); err != nil {
			return nil, panelErr(http.StatusTooManyRequests, "ticket message limit reached")
		}
		t.Status = "answered"
		if err := save(); err != nil {
			return nil, err
		}
		ws.emitPublicEvent("ticket.replied", map[string]any{"id": t.ID, "telegram_user_id": t.TelegramUserID})
		lang := rt.langOf(t.TelegramUserID)
		delivered := rt.sendHTMLDirect(t.TelegramUserID, fmt.Sprintf("🎫 <b>%s #%d</b>\n\n%s",
			shopText(lang, "پاسخ پشتیبانی", "Support reply"), t.ID, sbEsc(strings.TrimSpace(in.Text))),
			inlineKeyboard(sbMainRow(lang))) == nil
		return map[string]any{"answered": true, "delivered": delivered}, nil

	case "ticket_close":
		var in struct {
			ID int64 `json:"id"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		t, ok := st.Tickets[strconv.FormatInt(in.ID, 10)]
		if !ok {
			return nil, panelErr(http.StatusNotFound, "ticket not found")
		}
		if t.Status == "closed" {
			return nil, panelErr(http.StatusConflict, "ticket already closed")
		}
		t.Status = "closed"
		t.UpdatedAt = rt.now
		if err := save(); err != nil {
			return nil, err
		}
		lang := rt.langOf(t.TelegramUserID)
		delivered := rt.sendHTMLDirect(t.TelegramUserID, fmt.Sprintf(shopText(lang,
			"🎫 تیکت #%d بسته شد.", "🎫 Ticket #%d was closed."), in.ID),
			inlineKeyboard(sbMainRow(lang))) == nil
		return map[string]any{"closed": true, "delivered": delivered}, nil

	case "order_decide":
		var in struct {
			ID     string `json:"id"`
			Action string `json:"action"` // approve|reject
			Reason string `json:"reason"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if in.Action != "approve" && in.Action != "reject" {
			return nil, fmt.Errorf("action must be approve or reject")
		}
		order, ok := st.Orders[in.ID]
		if !ok {
			return nil, panelErr(http.StatusNotFound, "order not found")
		}
		if ws.salesScope != "" && isPanelOrderKind(order.Kind) {
			return nil, panelErr(http.StatusForbidden,
				"سفارش پنل فقط توسط مدیر اصلی بررسی می‌شود")
		}
		if order.Status != "pending" && order.Status != "provisioning" && order.Status != "awaiting_payment" {
			return nil, panelErr(http.StatusConflict, "order already decided")
		}
		// Round 79 (host parity with decideOrder's extra-admin
		// guard): the panel path runs decideOrder under a
		// synthetic main-admin identity, so without this gate an
		// extra panel admin, a reseller in their own scope, or a
		// scoped orders:write key could manually approve an
		// unpaid online / non-card order and mint the balance,
		// subscription or panel credit with no payment. Only
		// the primary admin keeps that manual-settle rescue;
		// card / wallet_card receipt review stays open to every
		// panel operator, and rejecting is unchanged.
		if in.Action == "approve" && !req.primaryAdmin &&
			(order.Status == "awaiting_payment" ||
				(order.PayMethod != "card" && order.PayMethod != "wallet_card")) {
			return nil, panelErr(http.StatusForbidden,
				"تأیید دستی سفارش آنلاین پرداخت‌نشده فقط با مدیر اصلی است؛ سفارش کارت‌به‌کارت را می‌توانید تأیید کنید")
		}
		reason := in.Reason
		if reason == "" {
			reason = "other"
		}
		// Same code path as the bot admin button.
		cb := &tgCallback{ID: "panel", From: &tgUser{ID: rt.managerChatID()}}
		data := "order:approve:" + in.ID
		if in.Action == "reject" {
			// ord:rj:<id>:<picker> — map free reason onto picker keys.
			pick := "5"
			for k, v := range sbRejectPicker {
				if v == reason {
					pick = k
				}
			}
			data = "ord:rj:" + in.ID + ":" + pick
		}
		rt.decideOrder(rt.managerChatID(), cb, data)
		// Round 87: decideOrder refuses some decisions without
		// changing the order (provisioning reject, partially
		// settled panel order, stock exhausted, failed
		// provision/settle). Answering ok:true with the unchanged
		// status was a false success; report the refusal as a
		// conflict carrying the real status instead.
		finalStatus := st.Orders[in.ID].Status
		wantStatus := "approved"
		if in.Action == "reject" {
			wantStatus = "rejected"
		}
		if finalStatus != wantStatus {
			return nil, panelErr(http.StatusConflict,
				"تصمیم روی سفارش اعمال نشد؛ وضعیت سفارش همچنان «"+finalStatus+"» است (order decision was not applied; status remains "+finalStatus+")")
		}
		return map[string]any{"status": finalStatus}, nil

	case "callback_reset":
		var in struct {
			ID string `json:"id"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		order, ok := st.Orders[in.ID]
		if !ok {
			return nil, panelErr(http.StatusNotFound, "order not found")
		}
		order.CallbackAttempts = 0
		order.CallbackWindowAt = rt.now
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"reset": true}, nil

	case "broadcast_send":
		var in struct {
			Audience string `json:"audience"`
			Text     string `json:"text"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Text) == "" {
			return nil, fmt.Errorf("message text is empty")
		}
		if ws.salesScope != "" && in.Audience == "resellers" {
			return nil, panelErr(http.StatusForbidden,
				"نماینده نمی‌تواند به نماینده‌های دیگر پیام همگانی بفرستد")
		}
		queued, dropped := rt.doBroadcastAudience(in.Audience, strings.TrimSpace(in.Text))
		// "sent" kept for panel compatibility = queued count;
		// delivery itself is the worker's, per recipient.
		return map[string]any{"sent": queued, "queued": queued, "dropped": dropped, "delivered": false}, nil

	case "broadcast_schedule":
		var in struct {
			Audience   string `json:"audience"`
			Text       string `json:"text"`
			DelayHours int    `json:"delay_hours"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Text) == "" || in.DelayHours < 0 {
			return nil, fmt.Errorf("text and delay are required")
		}
		if in.DelayHours > maxBroadcastDelayHours {
			return nil, panelErr(http.StatusBadRequest,
				"زمان‌بندی حداکثر ۱۴۴۰ ساعت (۶۰ روز) بعد ممکن است")
		}
		if utf8.RuneCountInString(strings.TrimSpace(in.Text)) > maxBroadcastTextRunes {
			return nil, panelErr(http.StatusBadRequest,
				"متن پیام همگانی حداکثر ۳۰۰۰ نویسه است")
		}
		if ws.salesScope != "" && in.Audience == "resellers" {
			return nil, panelErr(http.StatusForbidden,
				"نماینده نمی‌تواند به نماینده‌های دیگر پیام همگانی بفرستد")
		}
		pending := 0
		for _, existing := range shop.Scheduled {
			if existing.SentAt == 0 {
				pending++
			}
		}
		if pending >= maxPendingScheduled {
			return nil, panelErr(http.StatusBadRequest,
				"سقف پیام‌های همگانی زمان‌بندی‌شده پر شده است؛ اول یکی را لغو کنید")
		}
		item := salesScheduledBroadcast{
			ID: sbRandomHex(6), Audience: in.Audience,
			Text:   strings.TrimSpace(in.Text),
			SendAt: rt.now + int64(in.DelayHours)*3600,
		}
		shop.Scheduled = append(shop.Scheduled, item)
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"id": item.ID, "send_at": item.SendAt}, nil

	case "broadcast_cancel":
		var in struct {
			ID string `json:"id"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		found, alreadySent := false, false
		queuedAlready, pendingDropped := 0, 0
		out := make([]salesScheduledBroadcast, 0, len(shop.Scheduled))
		for _, item := range shop.Scheduled {
			if item.ID == in.ID {
				found = true
				if item.SentAt != 0 {
					alreadySent = true
					out = append(out, item)
				} else {
					// Partially queued (round 14): the queued
					// part still delivers; only the pending
					// tail is cancelled, and the response
					// says so.
					queuedAlready = item.SentCount
					pendingDropped = len(item.PendingIDs)
				}
				continue
			}
			out = append(out, item)
		}
		if !found {
			return nil, panelErr(http.StatusNotFound, "scheduled broadcast not found")
		}
		if alreadySent {
			return nil, panelErr(http.StatusConflict, "scheduled broadcast already sent")
		}
		shop.Scheduled = out
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{"cancelled": true, "queued": queuedAlready,
			"pending_dropped": pendingDropped}, nil

	case "gateway_test":
		var in struct {
			ID string `json:"id"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		order := &salesBotOrder{
			ID: sbRandomHex(8), Kind: "gateway_test",
			Price:     gatewayTestAmount(in.ID),
			PayMethod: "online", Status: "awaiting_payment",
			CreatedAt: rt.now, UpdatedAt: rt.now,
		}
		if st.Orders == nil {
			st.Orders = map[string]*salesBotOrder{}
		}
		st.Orders[order.ID] = order
		if err := save(); err != nil {
			return nil, err
		}
		payURL, note, err := rt.startOnlinePayment(order, in.ID)
		if err != nil {
			delete(st.Orders, order.ID)
			if err := save(); err != nil {
				return nil, err
			}
			return nil, err
		}
		return map[string]any{"pay_url": payURL, "note": note, "order_id": order.ID, "amount": order.Price}, nil

	case "join_test":
		// Round 78: capped, concurrent batch under one deadline
		// (this runs under salesBotMu).
		channels := shop.JoinChannels
		truncated := false
		if len(channels) > maxJoinLiveTestsPerSave {
			channels = channels[:maxJoinLiveTestsPerSave]
			truncated = true
		}
		results := []map[string]any{}
		for _, res := range rt.testJoinChannelsBatch(channels) {
			results = append(results, map[string]any{"chat": res.chat, "ok": res.ok, "detail": res.detail})
		}
		if truncated {
			results = append(results, map[string]any{
				"chat": "…", "ok": false,
				"detail": fmt.Sprintf("فقط %d کانال اول تست شد (سقف هر تست)؛ بقیه را بعد از کم‌کردن کانال‌ها تست کنید. / Only the first %d channels were tested (per-test cap).", maxJoinLiveTestsPerSave, maxJoinLiveTestsPerSave),
			})
		}
		return map[string]any{"results": results}, nil

	case "report_now":
		sent := rt.sendDailyReport(true)
		return map[string]any{"sent": sent}, nil

	case "backup_export":
		// Settings/plans/coupons/admins — no bot token, no gateway secrets.
		shopCopy := *shop
		shopCopy.Gateways = nil
		return map[string]any{
			"format": "RMD-SALES-BACKUP-1",
			"plans":  bot.Plans,
			"config": service.LoadSalesBotConfig(ws.db),
			"shop":   shopCopy,
			"coupons": func() []*salesCoupon {
				out := []*salesCoupon{}
				for _, c := range st.Coupons {
					out = append(out, c)
				}
				return out
			}(),
		}, nil

	case "backup_restore":
		var in struct {
			Format  string              `json:"format"`
			Plans   []service.SalesPlan `json:"plans"`
			Shop    *salesShopConfig    `json:"shop"`
			Coupons []*salesCoupon      `json:"coupons"`
			Confirm bool                `json:"confirm"`
		}
		if err := decodeInto(req.Data, &in); err != nil {
			return nil, err
		}
		if !in.Confirm || in.Format != "RMD-SALES-BACKUP-1" {
			return nil, fmt.Errorf("not an RMD sales backup or not confirmed")
		}
		if in.Plans == nil && in.Shop == nil && in.Coupons == nil {
			return nil, fmt.Errorf("backup contains nothing to restore")
		}
		// Validate/normalise EVERYTHING under the same rules as
		// the individual saves (plans, save_shop, coupon_save)
		// before mutating anything: a bad coupon or shop config
		// must not leave a half-restored backup behind.
		var plans []service.SalesPlan
		if in.Plans != nil {
			allowed, _ := ws.allowedPlans()
			validated, err := service.ValidateSalesPlans(in.Plans, allowed)
			if err != nil {
				return nil, err
			}
			plans = validated
		}
		var nextCoupons map[string]*salesCoupon
		if in.Coupons != nil {
			nextCoupons = map[string]*salesCoupon{}
			for _, c := range in.Coupons {
				if c == nil {
					return nil, fmt.Errorf("invalid coupon in backup")
				}
				cp := *c
				if err := normalizeCouponForSave(&cp); err != nil {
					return nil, fmt.Errorf("invalid coupon %q in backup: %w", c.Code, err)
				}
				if _, dup := nextCoupons[cp.Code]; dup {
					return nil, fmt.Errorf("duplicate coupon %q in backup", cp.Code)
				}
				nextCoupons[cp.Code] = &cp
			}
		}
		if in.Shop != nil {
			in.Shop.Gateways = shop.Gateways
			in.Shop.Scheduled = shop.Scheduled
			in.Shop.LastDailyReportAt = shop.LastDailyReportAt
			in.Shop.LastCapAlertAt = shop.LastCapAlertAt
			in.Shop.BulkRuns = shop.BulkRuns
			in.Shop.ensure()
			if err := validateShopConfigForSave(in.Shop); err != nil {
				return nil, err
			}
			if err := validateJoinChannelsForSave(rt, shop.JoinChannels, in.Shop); err != nil {
				return nil, err
			}
		}
		// All valid: apply.
		if plans != nil {
			bot.Plans = plans
			bot.PlansUpdatedAt = rt.now
			if err := ws.saveSalesBot(bot); err != nil {
				return nil, err
			}
		}
		restoredCoupons := 0
		if nextCoupons != nil {
			st.Coupons = nextCoupons
			restoredCoupons = len(nextCoupons)
		}
		if in.Shop != nil {
			st.Shop = *in.Shop
		}
		if err := save(); err != nil {
			return nil, err
		}
		return map[string]any{
			"restored": true, "plans": len(bot.Plans),
			"coupons": restoredCoupons, "shop": in.Shop != nil,
		}, nil
	}
	return nil, fmt.Errorf("unknown action %q", req.Action)
}

// scopedPublicOrigin / scopedMiniAppURL keep the master panel
// domain out of a reseller's panel view (round 34); gateway
// webhook addresses stay, as the reseller must register them.
func scopedPublicOrigin(ws *WebServer) string {
	if ws.salesScope != "" {
		return ""
	}
	return ws.salesPublicOrigin()
}

func scopedMiniAppURL(ws *WebServer, rt *salesBotRuntime) string {
	if ws.salesScope != "" {
		return ""
	}
	return rt.miniAppURL()
}
