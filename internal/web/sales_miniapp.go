package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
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

const miniAppInitDataMaxAge = 24 * time.Hour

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
		authDate-now.Unix() > 300 {
		return nil, fmt.Errorf("stale init data")
	}
	var user miniAppUser
	if err := json.Unmarshal([]byte(values.Get("user")), &user); err != nil || user.ID == 0 {
		return nil, fmt.Errorf("bad user")
	}
	return &user, nil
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
	InitData   string `json:"init_data"`
	Action     string `json:"action"`
	PlanID     string `json:"plan_id"`
	ClientID   string `json:"client_id"`
	CouponCode string `json:"coupon_code"`
	PayMethod  string `json:"pay_method"` // wallet|online|card|wallet_online|wallet_card (split, buy/renew/panel_buy only)
	GatewayID  string `json:"online_id"`
	Amount     int64  `json:"amount"`
	Receipt    string `json:"receipt"`
	// ExpectedWalletShare is the split wallet share the page
	// quoted; when present, a balance that no longer yields
	// exactly that share refuses the order instead of silently
	// changing the external amount on the receipt/gateway.
	ExpectedWalletShare *int64 `json:"expected_wallet_share"`
	Text                string `json:"text"`
	TicketID            int64  `json:"ticket_id"`
}

// handleMiniAppAPI is the mini app's JSON API. Caller (the webhook
// handler) holds salesBotMu, so every action is serialised with bot
// updates and money moves stay atomic.
func (ws *WebServer) handleMiniAppAPI(w http.ResponseWriter, r *http.Request) {
	writeJSON := func(status int, payload map[string]any) {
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
	bot := ws.loadSalesBot()
	if !bot.Enabled || bot.Token == "" {
		writeJSON(http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "bot_off"})
		return
	}
	var req miniAppRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(http.StatusBadRequest, map[string]any{"ok": false, "error": "bad_request"})
		return
	}
	tgUser, err := verifyInitData(req.InitData, bot.Token, time.Now())
	if err != nil {
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "error": "bad_init_data"})
		return
	}
	rt := ws.newSalesBotRuntime(r.Context(), bot)
	if rt.state.loadErr != nil {
		writeJSON(http.StatusInternalServerError, map[string]any{"ok": false, "error": "state_unavailable"})
		return
	}
	defer rt.saveState()
	shim := tgUserShim(tgUser)
	u := rt.user(&shim)
	lang := u.Lang
	if rt.isBlocked(u.ID) && !rt.isAdmin(u.ID) {
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "error": "blocked"})
		return
	}
	fail := func(code string) {
		writeJSON(http.StatusOK, map[string]any{
			"ok": false, "error": code,
			"message": checkoutErrText(lang, code),
		})
	}
	// Rules gate, same as the bot: nothing sells before acceptance.
	if !rt.rulesAccepted(u) && req.Action != "accept_rules" && req.Action != "me" {
		writeJSON(http.StatusOK, map[string]any{
			"ok": false, "error": "rules_required",
			"rules_fa": rt.rulesFA(), "rules_en": rt.rulesEN(),
		})
		return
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
		plan, ok := rt.planByID(req.PlanID)
		if !ok {
			fail("plan_unavailable")
			return
		}
		discount, reason := rt.couponDiscountFor(req.CouponCode, plan.Price, u.ID)
		if reason != "" {
			fail("coupon:" + reason)
			return
		}
		writeJSON(http.StatusOK, map[string]any{
			"ok": true, "discount": discount, "due": plan.Price - discount,
		})
	case "buy", "renew":
		plan, ok := rt.planByID(req.PlanID)
		if !ok {
			fail("plan_unavailable")
			return
		}
		kind := "new"
		if req.Action == "renew" {
			kind = "renewal"
		}
		if isSplitPayMethod(req.PayMethod) && req.ExpectedWalletShare != nil {
			discount := int64(0)
			if req.CouponCode != "" {
				d, reason := rt.couponDiscountFor(req.CouponCode, plan.Price, u.ID)
				if reason == "" {
					discount = d
				}
			}
			if splitWalletShare(u.WalletBalance, plan.Price-discount) != *req.ExpectedWalletShare {
				fail("balance_changed")
				return
			}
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
			if min := ws.loadPaygSettings().PanelMinBalance; amount < min {
				amount = min
			}
		}
		if kind == "panel" && isSplitPayMethod(req.PayMethod) &&
			req.ExpectedWalletShare != nil &&
			splitWalletShare(u.WalletBalance, amount) != *req.ExpectedWalletShare {
			fail("balance_changed")
			return
		}
		order, payURL, note, err := rt.createPanelOrder(u, kind, amount,
			req.PayMethod, req.GatewayID, req.Receipt)
		rt.miniAppOrderResult(writeJSON, lang, order, payURL, note, err)
	case "topup":
		order, payURL, note, err := rt.createTopupOrder(u, req.Amount,
			req.PayMethod, req.GatewayID, req.Receipt)
		rt.miniAppOrderResult(writeJSON, lang, order, payURL, note, err)
	case "gift":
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
		text := strings.TrimSpace(req.Text)
		if text == "" {
			fail("receipt_required")
			return
		}
		t := rt.createTicket(u, sbTruncateRunes(text, 2000))
		writeJSON(http.StatusOK, map[string]any{"ok": true, "ticket_id": t.ID, "state": rt.miniAppState(u)})
	case "ticket_reply":
		t, ok := rt.state.Tickets[strconv.FormatInt(req.TicketID, 10)]
		text := strings.TrimSpace(req.Text)
		if !ok || t.TelegramUserID != u.ID || t.Status == "closed" || text == "" {
			fail("plan_unavailable")
			return
		}
		t.Messages = append(t.Messages, salesTicketMsg{From: "buyer", Text: sbTruncateRunes(text, 2000), At: rt.now})
		t.Status = "open"
		t.UpdatedAt = rt.now
		rt.saveState()
		ws.emitPublicEvent("ticket.replied", map[string]any{"id": t.ID, "telegram_user_id": t.TelegramUserID, "from": "buyer"})
		rt.notifyAdminTicket(t)
		writeJSON(http.StatusOK, map[string]any{"ok": true, "state": rt.miniAppState(u)})
	default:
		writeJSON(http.StatusBadRequest, map[string]any{"ok": false, "error": "unknown_action"})
	}
}

func tgUserShim(u *miniAppUser) tgUser {
	return tgUser{ID: u.ID, Username: u.Username, FirstName: u.FirstName, LanguageCode: u.LanguageCode}
}

func (rt *salesBotRuntime) miniAppOrderResult(
	writeJSON func(int, map[string]any), lang string,
	order *salesBotOrder, payURL, note string, err error) {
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
				"ok": false, "error": "settle_failed",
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
		payload["note"] = html.UnescapeString(strings.NewReplacer(
			"<code>", "", "</code>", "").Replace(note))
	}
	writeJSON(http.StatusOK, payload)
}

// miniAppState is everything the page renders. No secrets, no other
// buyers' data, subscription links only for the owner's own subs.
func (rt *salesBotRuntime) miniAppState(u *salesBotUser) map[string]any {
	lang := u.Lang
	plans := []map[string]any{}
	for _, p := range rt.enabledPlans() {
		plans = append(plans, map[string]any{
			"id": p.ID, "label": sbPlanLabel(p, lang), "days": p.Days,
			"traffic_gb": p.TrafficGB, "price": p.Price,
		})
	}
	subs := []map[string]any{}
	for _, sub := range rt.ownSubscriptions(u.ID) {
		client := rt.clientFor(sub)
		if client == nil {
			continue
		}
		entry := map[string]any{
			"client_id": sub.PanelClientID, "profile": sub.Profile,
			"expires_at": sub.ExpiresAt, "enabled": client.Enabled,
			"used_gb":  float64(client.TrafficUsedBytes) / (1024 * 1024 * 1024),
			"limit_gb": client.TrafficLimitGB,
		}
		if link := rt.ws.subscriptionLinkForClient(client); link != "" {
			entry["link"] = link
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
			msgs = append(msgs, map[string]any{"from": m.From, "text": m.Text, "at": m.At})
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
			"id": def.ID, "label": rt.gatewayConfig(def.ID).buyerLabel(def, lang),
		})
	}
	invited, earned := rt.referralStats(u.ID)
	brand := strings.TrimSpace(rt.cfg.BrandName)
	// Panel section (master bot only; reseller scope and
	// sell_mode=dns report enabled=false and the page hides it).
	panel := map[string]any{"enabled": rt.ws.panelSellEnabled()}
	if rt.ws.panelSellEnabled() {
		settings := rt.ws.loadPaygSettings()
		panel["min_balance"] = settings.PanelMinBalance
		panel["min_charge"] = settings.MinCharge
		panel["fixed_hourly"] = settings.FixedHourly
		panel["user_hourly"] = settings.UserHourly
		if existing := rt.ws.resellerByTelegramID(u.ID); existing != nil {
			balance := int64(0)
			if wallet, _ := rt.ws.db.GetResellerWallet(existing.ID); wallet != nil {
				balance = wallet.BalanceMicro / paygMicro
			}
			panel["has_panel"] = true
			panel["username"] = existing.Username
			panel["balance"] = balance
		} else {
			panel["has_panel"] = false
		}
	}
	return map[string]any{
		"dns_enabled": rt.ws.dnsSellEnabled(), "panel": panel,
		"lang": lang, "brand": brand,
		"accent": rt.shop().AccentColor, "logo": rt.shop().PanelLogoData,
		"trust": map[string]any{"enabled": rt.shop().TrustEnabled && shopBool(rt.shop().TrustShowButton, true),
			"title": rt.shop().TrustTitle, "link": rt.shop().TrustLink},
		"rules_accepted": rt.rulesAccepted(u),
		"rules_fa":       rt.rulesFA(), "rules_en": rt.rulesEN(),
		"wallet_enabled": rt.walletEnabled(),
		"balance":        u.WalletBalance,
		"plans":          plans, "subs": subs, "orders": orders,
		"txns": txns, "tickets": tickets, "online": gateways,
		"card_number": strings.TrimSpace(rt.cfg.CardNumber),
		"card_holder": strings.TrimSpace(rt.cfg.CardHolder),
		"referral": map[string]any{
			"link": rt.referralLink(u), "percent": rt.shop().ReferralPercent,
			"invited": invited, "earned": earned,
		},
		"topup_min": shopTopupMin, "topup_max": shopTopupMax,
	}
}
