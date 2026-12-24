package web

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"whiteprivatedns/internal/service"
)

// The shop layer on top of the card-to-card sales bot: buyer wallet
// with a ledger, discount and gift codes, referral commission,
// support tickets, online payment (sales_gateway.go) and the
// Telegram mini app (sales_miniapp.go) — the host panel's shop
// features, brought to the server bot.
//
// All of it lives in the same sales_bot_state blob as users/orders
// and every mutation runs under salesBotMu with one saveState() as
// the commit, so a wallet debit, its ledger entry, the order and a
// coupon redemption land atomically or not at all. Amounts are
// toman, matching plan prices.
//
// Buyer copy says "پرداخت آنلاین / online payment" and never names
// the machinery behind the shop.

func shopText(lang, fa, en string) string { return admText(lang, fa, en) }

const (
	shopTopupMin = 10000
	shopTopupMax = 10000000
	// Ledger cap: the blob is rewritten whole on every save, so the
	// oldest entries fall off past this many (balances are stored on
	// the user, never recomputed from the ledger).
	shopWalletTxnCap = 10000
)

// salesShopConfig is the operator's shop configuration, edited from
// the bot's admin section (the panel UI is untouched by this layer).
type salesShopConfig struct {
	Gateways        map[string]*salesGatewayConfig `json:"gateways,omitempty"`
	ReferralPercent int                            `json:"referral_percent,omitempty"`
	WalletDisabled  bool                           `json:"wallet_disabled,omitempty"`
}

func (c *salesShopConfig) ensure() {
	if c.Gateways == nil {
		c.Gateways = map[string]*salesGatewayConfig{}
	}
	if c.ReferralPercent < 0 {
		c.ReferralPercent = 0
	}
	if c.ReferralPercent > 100 {
		c.ReferralPercent = 100
	}
}

func (rt *salesBotRuntime) shop() *salesShopConfig {
	rt.state.Shop.ensure()
	return &rt.state.Shop
}

func (rt *salesBotRuntime) walletEnabled() bool { return !rt.shop().WalletDisabled }

// enabledGateways lists configured+enabled gateways in registry order.
func (rt *salesBotRuntime) enabledGateways() []salesGatewayDef {
	var out []salesGatewayDef
	for _, def := range salesGatewayDefs {
		if cfg := rt.shop().Gateways[def.ID]; cfg != nil && cfg.Enabled && cfg.configured(def) {
			out = append(out, def)
		}
	}
	return out
}

func (rt *salesBotRuntime) gatewayConfig(id string) *salesGatewayConfig {
	return rt.shop().Gateways[id]
}

// --- public origin (mini app + payment callback) -------------------------------

// salesPublicOrigin is the HTTPS origin the webhook already uses, or
// "" when the panel has no HTTPS domain (IP mode): the mini app and
// online-payment callbacks cannot exist there, and callers say so
// plainly instead of handing out a link that can never open.
func (ws *WebServer) salesPublicOrigin() string {
	u, err := ws.salesBotWebhookURL()
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(u, salesBotWebhookPath)
}

const shopNoDomainFA = "برای مینی‌اپ و پرداخت آنلاین اول دامنهٔ HTTPS پنل (یا دامنهٔ اشتراک) را تنظیم کنید؛ در حالت IP این دو کار نمی‌کنند."
const shopNoDomainEN = "Set an HTTPS panel (or subscription) domain first: the mini app and online payment cannot work in IP mode."

func (rt *salesBotRuntime) miniAppURL() string {
	if !rt.bot.Enabled {
		return ""
	}
	origin := rt.ws.salesPublicOrigin()
	if origin == "" {
		return ""
	}
	return origin + salesBotWebhookPath + "?app=miniapp"
}

func (rt *salesBotRuntime) gatewayCallbackURL(gatewayID, orderID string) string {
	origin := rt.ws.salesPublicOrigin()
	if origin == "" {
		return ""
	}
	return origin + salesBotWebhookPath + "?pay=callback&gw=" + gatewayID + "&order=" + orderID
}

// --- wallet ---------------------------------------------------------------------

type salesWalletTxn struct {
	ID           string `json:"id"`
	TelegramUser int64  `json:"telegram_user_id"`
	Delta        int64  `json:"delta"`
	BalanceAfter int64  `json:"balance_after"`
	Kind         string `json:"kind"` // topup_card|topup_online|purchase|refund|commission|gift|admin_adjust
	OrderID      string `json:"order_id,omitempty"`
	CreatedAt    int64  `json:"created_at"`
}

func (rt *salesBotRuntime) walletUser(userID int64) *salesBotUser {
	key := strconv.FormatInt(userID, 10)
	u, ok := rt.state.Users[key]
	if !ok {
		u = &salesBotUser{ID: userID, Lang: "en", FirstSeenAt: rt.now}
		rt.state.Users[key] = u
	}
	return u
}

// walletMove applies one ledger movement. A debit that would take
// the balance negative is refused whole (ok=false, nothing moves).
// The caller saves state; balance + ledger entry commit together.
func (rt *salesBotRuntime) walletMove(userID, delta int64, kind, orderID string) (int64, bool) {
	u := rt.walletUser(userID)
	if delta < 0 && u.WalletBalance+delta < 0 {
		return u.WalletBalance, false
	}
	u.WalletBalance += delta
	rt.state.WalletTxns = append(rt.state.WalletTxns, salesWalletTxn{
		ID: sbRandomHex(8), TelegramUser: userID, Delta: delta,
		BalanceAfter: u.WalletBalance, Kind: kind, OrderID: orderID,
		CreatedAt: rt.now,
	})
	if len(rt.state.WalletTxns) > shopWalletTxnCap {
		rt.state.WalletTxns = rt.state.WalletTxns[len(rt.state.WalletTxns)-shopWalletTxnCap:]
	}
	return u.WalletBalance, true
}

func (rt *salesBotRuntime) walletTxnsFor(userID int64, limit int) []salesWalletTxn {
	var out []salesWalletTxn
	for i := len(rt.state.WalletTxns) - 1; i >= 0 && len(out) < limit; i-- {
		if rt.state.WalletTxns[i].TelegramUser == userID {
			out = append(out, rt.state.WalletTxns[i])
		}
	}
	return out
}

func walletTxnLabel(kind, lang string) string {
	labels := map[string][2]string{
		"topup_card":   {"شارژ کیف پول", "Wallet top-up"},
		"topup_online": {"شارژ کیف پول (آنلاین)", "Wallet top-up (online)"},
		"purchase":     {"خرید اشتراک", "Subscription purchase"},
		"refund":       {"برگشت مبلغ", "Refund"},
		"commission":   {"پورسانت زیرمجموعه", "Referral commission"},
		"gift":         {"کد هدیه", "Gift code"},
		"admin_adjust": {"اصلاح توسط مدیریت", "Admin adjustment"},
	}
	pair, ok := labels[kind]
	if !ok {
		return kind
	}
	if lang == "fa" {
		return pair[0]
	}
	return pair[1]
}

// refundPaidOrder returns a paid order's money to the buyer's wallet
// (rejection after online/wallet payment). Idempotent via Paid.
func (rt *salesBotRuntime) refundPaidOrder(order *salesBotOrder) int64 {
	if !order.Paid || order.Price <= 0 || order.Kind == "topup" {
		return 0
	}
	order.Paid = false
	rt.walletMove(order.TelegramUserID, order.Price, "refund", order.ID)
	return order.Price
}

func (rt *salesBotRuntime) notifyWalletCredited(order *salesBotOrder) {
	lang := rt.langOf(order.TelegramUserID)
	u := rt.walletUser(order.TelegramUserID)
	_ = rt.sendHTML(order.TelegramUserID, fmt.Sprintf("%s\n\n%s: <b>%s</b>\n%s: <b>%s</b>",
		shopText(lang, "👛 <b>کیف پول شما شارژ شد.</b>", "👛 <b>Your wallet was topped up.</b>"),
		shopText(lang, "مبلغ شارژ", "Top-up amount"), sbFormatPrice(order.Price, lang),
		shopText(lang, "موجودی", "Balance"), sbFormatPrice(u.WalletBalance, lang)),
		inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "menu_buy"), "menu:buy")},
			sbMainRow(lang)))
}

// --- coupons & gift codes --------------------------------------------------------

type salesCoupon struct {
	Code         string         `json:"code"`
	Kind         string         `json:"kind"`               // percent|fixed|gift
	Value        int64          `json:"value"`              // percent 1..100, else toman
	MaxUses      int            `json:"max_uses,omitempty"` // 0 = unlimited
	UsedCount    int            `json:"used_count,omitempty"`
	PerUserLimit int            `json:"per_user_limit,omitempty"` // 0 = unlimited
	UsedBy       map[string]int `json:"used_by,omitempty"`
	MinAmount    int64          `json:"min_amount,omitempty"`
	ExpiresAt    int64          `json:"expires_at,omitempty"`
	Enabled      bool           `json:"enabled"`
	CreatedAt    int64          `json:"created_at"`
}

func normalizeCouponCode(code string) string {
	return strings.ToUpper(strings.TrimSpace(code))
}

var couponCodeOK = func(code string) bool {
	if len(code) < 3 || len(code) > 32 {
		return false
	}
	for _, r := range code {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// couponDiscountFor validates a discount code against a list price
// and returns the discount. reason is a short code for localisation.
func (rt *salesBotRuntime) couponDiscountFor(code string, listPrice, userID int64) (int64, string) {
	c, ok := rt.state.Coupons[normalizeCouponCode(code)]
	if !ok || !c.Enabled {
		return 0, "not_found"
	}
	if c.Kind == "gift" {
		return 0, "is_gift"
	}
	if c.ExpiresAt > 0 && rt.now > c.ExpiresAt {
		return 0, "expired"
	}
	if c.MaxUses > 0 && c.UsedCount >= c.MaxUses {
		return 0, "exhausted"
	}
	if c.PerUserLimit > 0 && c.UsedBy[strconv.FormatInt(userID, 10)] >= c.PerUserLimit {
		return 0, "per_user"
	}
	if c.MinAmount > 0 && listPrice < c.MinAmount {
		return 0, "min_amount"
	}
	var discount int64
	if c.Kind == "percent" {
		discount = listPrice * c.Value / 100
	} else {
		discount = c.Value
	}
	if discount > listPrice {
		discount = listPrice
	}
	if discount <= 0 {
		return 0, "not_found"
	}
	return discount, ""
}

func couponReasonText(lang, reason string) string {
	switch reason {
	case "is_gift":
		return shopText(lang, "این کد هدیه است؛ از بخش کیف پول واردش کنید.", "This is a gift code; redeem it from the wallet section.")
	case "expired":
		return shopText(lang, "این کد منقضی شده است.", "This code has expired.")
	case "exhausted", "per_user":
		return shopText(lang, "سقف استفاده از این کد پر شده است.", "This code has reached its use limit.")
	case "min_amount":
		return shopText(lang, "مبلغ سفارش برای این کد کم است.", "The order amount is too low for this code.")
	}
	return shopText(lang, "این کد معتبر نیست.", "This code is not valid.")
}

// sessionDiscount is the discount the checkout session currently
// carries (revalidated against the live coupon every time, so a
// code disabled mid-checkout stops applying).
func (rt *salesBotRuntime) sessionDiscount(sess salesBotSession, listPrice int64) int64 {
	if sess.CouponCode == "" {
		return 0
	}
	// The session does not carry the user id; per-user limits are
	// enforced again at order creation. Here only shape matters.
	c, ok := rt.state.Coupons[normalizeCouponCode(sess.CouponCode)]
	if !ok || !c.Enabled || c.Kind == "gift" ||
		(c.ExpiresAt > 0 && rt.now > c.ExpiresAt) ||
		(c.MaxUses > 0 && c.UsedCount >= c.MaxUses) ||
		(c.MinAmount > 0 && listPrice < c.MinAmount) {
		return 0
	}
	discount := c.Value
	if c.Kind == "percent" {
		discount = listPrice * c.Value / 100
	}
	if discount > listPrice {
		discount = listPrice
	}
	if discount < 0 {
		return 0
	}
	return discount
}

func (rt *salesBotRuntime) countCouponUse(order *salesBotOrder) {
	if order.DiscountCode == "" || order.CouponCounted {
		return
	}
	c, ok := rt.state.Coupons[normalizeCouponCode(order.DiscountCode)]
	if !ok {
		return
	}
	if c.UsedBy == nil {
		c.UsedBy = map[string]int{}
	}
	c.UsedCount++
	c.UsedBy[strconv.FormatInt(order.TelegramUserID, 10)]++
	order.CouponCounted = true
}

func (rt *salesBotRuntime) releaseCouponUse(order *salesBotOrder) {
	if !order.CouponCounted {
		return
	}
	order.CouponCounted = false
	c, ok := rt.state.Coupons[normalizeCouponCode(order.DiscountCode)]
	if !ok {
		return
	}
	if c.UsedCount > 0 {
		c.UsedCount--
	}
	key := strconv.FormatInt(order.TelegramUserID, 10)
	if c.UsedBy[key] > 0 {
		c.UsedBy[key]--
	}
}

// redeemGift credits a gift code to the wallet, once per use slot.
func (rt *salesBotRuntime) redeemGift(u *salesBotUser, code string) (int64, string) {
	c, ok := rt.state.Coupons[normalizeCouponCode(code)]
	if !ok || !c.Enabled {
		return 0, "not_found"
	}
	if c.Kind != "gift" {
		return 0, "is_discount"
	}
	if c.ExpiresAt > 0 && rt.now > c.ExpiresAt {
		return 0, "expired"
	}
	if c.MaxUses > 0 && c.UsedCount >= c.MaxUses {
		return 0, "exhausted"
	}
	if c.PerUserLimit > 0 && c.UsedBy[strconv.FormatInt(u.ID, 10)] >= c.PerUserLimit {
		return 0, "per_user"
	}
	if c.UsedBy == nil {
		c.UsedBy = map[string]int{}
	}
	c.UsedCount++
	c.UsedBy[strconv.FormatInt(u.ID, 10)]++
	rt.walletMove(u.ID, c.Value, "gift", "")
	rt.saveState()
	return c.Value, ""
}

// --- referral ---------------------------------------------------------------------

func (rt *salesBotRuntime) refCodeFor(u *salesBotUser) string {
	if u.RefCode == "" {
		u.RefCode = "R" + strings.ToUpper(sbRandomHex(4))
		rt.saveState()
	}
	return u.RefCode
}

func (rt *salesBotRuntime) referralLink(u *salesBotUser) string {
	code := rt.refCodeFor(u)
	if rt.bot.BotUsername != "" {
		return "https://t.me/" + rt.bot.BotUsername + "?start=ref_" + code
	}
	return "ref_" + code
}

// applyReferralPayload records the referrer for a brand-new buyer:
// only when they have no referrer yet, no orders, and the code is
// someone else's. Existing buyers cannot be re-attributed.
func (rt *salesBotRuntime) applyReferralPayload(u *salesBotUser, payload string) {
	if u.ReferrerID != 0 || !strings.HasPrefix(payload, "ref_") {
		return
	}
	code := strings.TrimPrefix(payload, "ref_")
	for _, o := range rt.state.Orders {
		if o.TelegramUserID == u.ID {
			return
		}
	}
	for _, other := range rt.state.Users {
		if other.ID != u.ID && other.RefCode != "" &&
			strings.EqualFold(other.RefCode, code) {
			u.ReferrerID = other.ID
			rt.saveState()
			return
		}
	}
}

func (rt *salesBotRuntime) referralStats(userID int64) (invited int, earned int64) {
	for _, u := range rt.state.Users {
		if u.ReferrerID == userID {
			invited++
		}
	}
	for _, txn := range rt.state.WalletTxns {
		if txn.TelegramUser == userID && txn.Kind == "commission" && txn.Delta > 0 {
			earned += txn.Delta
		}
	}
	return invited, earned
}

// applyReferralCommission credits the buyer's referrer once per
// approved paid plan order. Caller saves state.
func (rt *salesBotRuntime) applyReferralCommission(order *salesBotOrder) {
	percent := int64(rt.shop().ReferralPercent)
	if order.CommissionCredited || order.Kind == "topup" ||
		order.Price <= 0 || percent <= 0 {
		return
	}
	buyer, ok := rt.state.Users[strconv.FormatInt(order.TelegramUserID, 10)]
	if !ok || buyer.ReferrerID == 0 || buyer.ReferrerID == order.TelegramUserID {
		return
	}
	amount := order.Price * percent / 100
	if amount <= 0 {
		return
	}
	if amount > order.Price {
		amount = order.Price
	}
	order.CommissionAmount = amount
	order.CommissionCredited = true
	rt.walletMove(buyer.ReferrerID, amount, "commission", order.ID)
	lang := rt.langOf(buyer.ReferrerID)
	_ = rt.sendHTML(buyer.ReferrerID, fmt.Sprintf("%s\n\n%s: <b>%s</b>",
		shopText(lang, "👥 <b>پورسانت زیرمجموعه به کیف پول شما اضافه شد.</b>",
			"👥 <b>Referral commission added to your wallet.</b>"),
		shopText(lang, "مبلغ", "Amount"), sbFormatPrice(amount, lang)),
		inlineKeyboard(sbMainRow(lang)))
}

// --- tickets ------------------------------------------------------------------------

type salesTicketMsg struct {
	From string `json:"from"` // buyer|admin
	Text string `json:"text"`
	At   int64  `json:"at"`
}

type salesTicket struct {
	ID             int64            `json:"id"`
	TelegramUserID int64            `json:"telegram_user_id"`
	Username       string           `json:"username,omitempty"`
	Messages       []salesTicketMsg `json:"messages,omitempty"`
	Status         string           `json:"status"` // open|answered|closed
	CreatedAt      int64            `json:"created_at"`
	UpdatedAt      int64            `json:"updated_at"`
}

func (rt *salesBotRuntime) openTicketCount() int {
	n := 0
	for _, t := range rt.state.Tickets {
		if t.Status == "open" {
			n++
		}
	}
	return n
}

func (rt *salesBotRuntime) createTicket(u *salesBotUser, text string) *salesTicket {
	rt.state.NextTicketID++
	t := &salesTicket{
		ID: rt.state.NextTicketID, TelegramUserID: u.ID, Username: u.Username,
		Messages: []salesTicketMsg{{From: "buyer", Text: text, At: rt.now}},
		Status:   "open", CreatedAt: rt.now, UpdatedAt: rt.now,
	}
	rt.state.Tickets[strconv.FormatInt(t.ID, 10)] = t
	rt.saveState()
	rt.notifyAdminTicket(t)
	return t
}

func (rt *salesBotRuntime) notifyAdminTicket(t *salesTicket) {
	last := ""
	if len(t.Messages) > 0 {
		last = t.Messages[len(t.Messages)-1].Text
	}
	text := fmt.Sprintf("🎫 <b>تیکت #%d</b>\n👤 %s\n\n💬 %s",
		t.ID, sbEsc(rt.admUserLabel(t.Username, "fa")),
		sbEsc(sbTruncateRunes(last, 500)))
	for _, target := range rt.alertTargets() {
		var kb any
		if rt.isAdmin(target) {
			kb = inlineKeyboard([]map[string]any{
				kbButton("🎫 مشاهده تیکت", "adm:ticket:"+strconv.FormatInt(t.ID, 10)),
				kbButton("👑 مدیریت", "adm:home"),
			})
		}
		_ = rt.sendHTML(target, text, kb)
	}
}

func ticketStatusText(lang, status string) string {
	switch status {
	case "answered":
		return shopText(lang, "پاسخ داده شده", "answered")
	case "closed":
		return shopText(lang, "بسته شده", "closed")
	}
	return shopText(lang, "باز", "open")
}

func (rt *salesBotRuntime) ticketCard(lang string, t *salesTicket, admin bool) string {
	lines := []string{fmt.Sprintf("🎫 <b>%s #%d</b> · %s",
		shopText(lang, "تیکت", "Ticket"), t.ID, ticketStatusText(lang, t.Status)), ""}
	for _, m := range t.Messages {
		who := shopText(lang, "شما", "You")
		if m.From == "admin" {
			who = shopText(lang, "پشتیبانی", "Support")
		}
		if admin && m.From == "buyer" {
			who = rt.admUserLabel(t.Username, lang)
		}
		lines = append(lines, fmt.Sprintf("<b>%s:</b> %s", sbEsc(who), sbEsc(m.Text)), "")
	}
	return strings.Join(lines, "\n")
}

// --- checkout core (bot + mini app share this) ---------------------------------------

// checkoutError carries a stable code; callers localise it.
type checkoutError struct{ code string }

func (e *checkoutError) Error() string { return e.code }

func checkoutErrText(lang, code string) string {
	switch {
	case strings.HasPrefix(code, "coupon:"):
		return couponReasonText(lang, strings.TrimPrefix(code, "coupon:"))
	case code == "wallet_low":
		return shopText(lang, "موجودی کیف پول کافی نیست؛ اول کیف پول را شارژ کنید.", "Wallet balance is not enough; top up your wallet first.")
	case code == "online_unavailable":
		return shopText(lang, "پرداخت آنلاین در حال حاضر فعال نیست.", "Online payment is not available right now.")
	case code == "https_required":
		if lang == "fa" {
			return shopNoDomainFA
		}
		return shopNoDomainEN
	case code == "duplicate":
		return sbTr(lang, "duplicate_order")
	case code == "amount_invalid":
		return shopText(lang, fmt.Sprintf("مبلغ شارژ باید بین %s تا %s باشد.",
			sbFormatPrice(shopTopupMin, lang), sbFormatPrice(shopTopupMax, lang)),
			fmt.Sprintf("Top-up amount must be between %s and %s.",
				sbFormatPrice(shopTopupMin, lang), sbFormatPrice(shopTopupMax, lang)))
	case code == "receipt_required":
		return shopText(lang, "رسید پرداخت را وارد کنید.", "Enter the payment receipt.")
	case code == "card_missing":
		return sbTr(lang, "card_missing")
	case code == "no_sub":
		return sbTr(lang, "no_subs")
	}
	return sbTr(lang, "plan_unavailable")
}

// newShopOrder builds and stores an order with coupon accounting.
// Caller saves state (or settlePaidOrder does).
func (rt *salesBotRuntime) newShopOrder(u *salesBotUser, kind string, plan service.SalesPlan,
	clientID, couponCode string, discount int64, payMethod string) *salesBotOrder {
	order := &salesBotOrder{
		ID: sbRandomHex(12), Kind: kind, TelegramUserID: u.ID, Username: u.Username,
		PlanID: plan.ID, Profile: plan.ProfilePlan,
		Price: plan.Price - discount, ListPrice: plan.Price,
		DiscountCode: couponCode, DiscountAmount: discount,
		PayMethod: payMethod, Days: plan.Days, QuotaGB: plan.TrafficGB,
		TrafficReset: plan.TrafficReset, PanelClientID: clientID,
		CreatedAt: rt.now, UpdatedAt: rt.now,
	}
	if kind == "topup" {
		order.Price = plan.Price
		order.ListPrice = plan.Price
		order.Days, order.QuotaGB, order.PlanID, order.Profile = 0, 0, "", ""
	}
	rt.state.Orders[order.ID] = order
	rt.countCouponUse(order)
	return order
}

// settlePaidOrder finishes a paid order: wallet credit for a top-up,
// provisioning + delivery + commission for a plan. Idempotent: an
// already-approved order is a no-op. On provisioning failure the
// order goes back to pending (Paid stays set, so an admin rejection
// refunds to the wallet) and an error is returned.
func (rt *salesBotRuntime) settlePaidOrder(order *salesBotOrder) error {
	if order.Status == "approved" {
		return nil
	}
	if order.Kind == "topup" {
		order.Status = "approved"
		order.UpdatedAt = rt.now
		kind := "topup_online"
		if order.PayMethod == "card" {
			kind = "topup_card"
		}
		rt.walletMove(order.TelegramUserID, order.Price, kind, order.ID)
		rt.saveState()
		rt.notifyWalletCredited(order)
		return nil
	}
	order.Status = "provisioning"
	order.UpdatedAt = rt.now
	rt.saveState()
	client, err := rt.provisionOrder(order)
	if err != nil {
		order.Status = "pending"
		order.UpdatedAt = rt.now
		rt.saveState()
		rt.notifyAdminOrder(order)
		return err
	}
	var expiry int64
	if !client.ExpiresAt.IsZero() {
		expiry = client.ExpiresAt.Unix()
	}
	order.Status = "approved"
	order.PanelClientID = client.ID
	order.UpdatedAt = rt.now
	sub, exists := rt.state.Subscriptions[client.ID]
	if !exists {
		sub = &salesBotSubscription{PanelClientID: client.ID, CreatedAt: rt.now}
		rt.state.Subscriptions[client.ID] = sub
	}
	sub.TelegramUserID = order.TelegramUserID
	sub.Profile = order.Profile
	sub.PlanID = order.PlanID
	sub.ExpiresAt = expiry
	sub.UpdatedAt = rt.now
	rt.applyReferralCommission(order)
	rt.saveState()
	buyerLang := rt.langOf(order.TelegramUserID)
	readyKey := "sub_ready"
	if order.Kind == "renewal" {
		readyKey = "sub_renewed"
	}
	_ = rt.sendDelivery(order.TelegramUserID, buyerLang, readyKey,
		order.Profile, order.Days, order.QuotaGB, sub, client)
	return nil
}

// startOnlinePayment creates the gateway payment for an awaiting
// order and stores the gateway reference.
func (rt *salesBotRuntime) startOnlinePayment(order *salesBotOrder, gatewayID string) (string, error) {
	def, ok := salesGatewayDefByID(gatewayID)
	cfg := rt.gatewayConfig(gatewayID)
	if !ok || cfg == nil || !cfg.Enabled || !cfg.configured(def) {
		return "", &checkoutError{"online_unavailable"}
	}
	callback := rt.gatewayCallbackURL(gatewayID, order.ID)
	if callback == "" {
		return "", &checkoutError{"https_required"}
	}
	payURL, ref, err := gatewayCreate(rt.ctx, def, cfg, order.Price, order.ID, callback)
	if err != nil {
		return "", &checkoutError{"online_unavailable"}
	}
	order.GatewayID = gatewayID
	order.GatewayRef = ref
	order.Status = "awaiting_payment"
	order.UpdatedAt = rt.now
	rt.saveState()
	return payURL, nil
}

// createPlanOrder is the shared buy/renew checkout. payMethod:
// wallet|online|card. For card, receiptText is required and the
// order waits for admin approval exactly like the bot flow. Returns
// the order and, for online payment, the redirect URL.
func (rt *salesBotRuntime) createPlanOrder(u *salesBotUser, kind string, plan service.SalesPlan,
	clientID, couponCode, payMethod, gatewayID, receiptText string) (*salesBotOrder, string, error) {
	if !sbValidPlan(plan) {
		return nil, "", &checkoutError{"plan_unavailable"}
	}
	if kind != "renewal" {
		kind = "new"
		clientID = ""
	} else {
		sub, ok := rt.state.Subscriptions[clientID]
		if !ok || sub.TelegramUserID != u.ID || rt.clientFor(sub) == nil {
			return nil, "", &checkoutError{"no_sub"}
		}
		for _, o := range rt.state.Orders {
			if o.Kind == "renewal" && o.PanelClientID == clientID &&
				(o.Status == "pending" || o.Status == "provisioning" || o.Status == "awaiting_payment") {
				return nil, "", &checkoutError{"duplicate"}
			}
		}
	}
	var discount int64
	if couponCode != "" {
		d, reason := rt.couponDiscountFor(couponCode, plan.Price, u.ID)
		if reason != "" {
			return nil, "", &checkoutError{"coupon:" + reason}
		}
		discount = d
		couponCode = normalizeCouponCode(couponCode)
	}
	due := plan.Price - discount
	if due == 0 {
		payMethod = "free"
	}
	switch payMethod {
	case "free":
		order := rt.newShopOrder(u, kind, plan, clientID, couponCode, discount, "free")
		order.Paid, order.PaidAt = true, rt.now
		rt.saveState()
		if err := rt.settlePaidOrder(order); err != nil {
			return order, "", err
		}
		return order, "", nil
	case "wallet":
		if !rt.walletEnabled() || u.WalletBalance < due {
			return nil, "", &checkoutError{"wallet_low"}
		}
		order := rt.newShopOrder(u, kind, plan, clientID, couponCode, discount, "wallet")
		if _, ok := rt.walletMove(u.ID, -due, "purchase", order.ID); !ok {
			delete(rt.state.Orders, order.ID)
			rt.releaseCouponUse(order)
			return nil, "", &checkoutError{"wallet_low"}
		}
		order.WalletUsed = due
		order.Paid, order.PaidAt = true, rt.now
		rt.saveState()
		if err := rt.settlePaidOrder(order); err != nil {
			return order, "", err
		}
		return order, "", nil
	case "online":
		order := rt.newShopOrder(u, kind, plan, clientID, couponCode, discount, "online")
		rt.saveState()
		payURL, err := rt.startOnlinePayment(order, gatewayID)
		if err != nil {
			// Nothing was charged; drop the shell order and free the code.
			rt.releaseCouponUse(order)
			delete(rt.state.Orders, order.ID)
			rt.saveState()
			return nil, "", err
		}
		return order, payURL, nil
	case "card":
		if !sbValidCard(rt.cfg.CardNumber) {
			return nil, "", &checkoutError{"card_missing"}
		}
		if strings.TrimSpace(receiptText) == "" {
			return nil, "", &checkoutError{"receipt_required"}
		}
		order := rt.newShopOrder(u, kind, plan, clientID, couponCode, discount, "card")
		order.Status = "pending"
		order.ReceiptText = sbTruncateRunes(strings.TrimSpace(receiptText), 500)
		rt.saveState()
		rt.notifyAdminOrder(order)
		return order, "", nil
	}
	return nil, "", &checkoutError{"plan_unavailable"}
}

// createTopupOrder charges the wallet by card receipt (admin
// approval) or online payment (verified callback).
func (rt *salesBotRuntime) createTopupOrder(u *salesBotUser, amount int64,
	payMethod, gatewayID, receiptText string) (*salesBotOrder, string, error) {
	if !rt.walletEnabled() {
		return nil, "", &checkoutError{"wallet_low"}
	}
	if amount < shopTopupMin || amount > shopTopupMax {
		return nil, "", &checkoutError{"amount_invalid"}
	}
	plan := service.SalesPlan{Price: amount}
	switch payMethod {
	case "online":
		order := rt.newShopOrder(u, "topup", plan, "", "", 0, "online")
		rt.saveState()
		payURL, err := rt.startOnlinePayment(order, gatewayID)
		if err != nil {
			delete(rt.state.Orders, order.ID)
			rt.saveState()
			return nil, "", err
		}
		return order, payURL, nil
	case "card":
		if !sbValidCard(rt.cfg.CardNumber) {
			return nil, "", &checkoutError{"card_missing"}
		}
		if strings.TrimSpace(receiptText) == "" {
			return nil, "", &checkoutError{"receipt_required"}
		}
		order := rt.newShopOrder(u, "topup", plan, "", "", 0, "card")
		order.Status = "pending"
		order.ReceiptText = sbTruncateRunes(strings.TrimSpace(receiptText), 500)
		rt.saveState()
		rt.notifyAdminOrder(order)
		return order, "", nil
	}
	return nil, "", &checkoutError{"amount_invalid"}
}

// completeOnlineOrder settles a verified online payment exactly
// once; a repeat callback on an approved order is a no-op success.
func (rt *salesBotRuntime) completeOnlineOrder(order *salesBotOrder, txID string) error {
	if order.Status == "approved" {
		return nil
	}
	if order.Status != "awaiting_payment" && order.Status != "pending" {
		return fmt.Errorf("order not awaiting payment")
	}
	order.Paid, order.PaidAt = true, rt.now
	order.GatewayTxID = txID
	rt.saveState()
	return rt.settlePaidOrder(order)
}

// sortedCoupons / sortedTickets helpers for admin lists.
func (rt *salesBotRuntime) sortedCoupons() []*salesCoupon {
	out := make([]*salesCoupon, 0, len(rt.state.Coupons))
	for _, c := range rt.state.Coupons {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

func (rt *salesBotRuntime) sortedTickets(openOnly bool) []*salesTicket {
	var out []*salesTicket
	for _, t := range rt.state.Tickets {
		if openOnly && t.Status == "closed" {
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt > out[j].UpdatedAt })
	return out
}
