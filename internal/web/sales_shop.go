package web

import (
	"context"
	"errors"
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
	shopTopupMin = 1000
	shopTopupMax = 100000000
	// shopPanelOrderMax: panel orders buy up to the manual
	// product price cap (1e12), not the wallet top-up cap.
	shopPanelOrderMax = 1000000000000
	// Ledger cap: the blob is rewritten whole on every save, so the
	// oldest entries fall off past this many (balances are stored on
	// the user, never recomputed from the ledger).
	shopWalletTxnCap = 10000
)

// salesShopConfig is the operator's shop configuration, edited from
// the bot's admin section (the panel UI is untouched by this layer).
type salesLayout struct {
	Order   []string `json:"order,omitempty"`
	Hidden  []string `json:"hidden,omitempty"`
	Columns int      `json:"columns,omitempty"`
}

type salesJoinChannel struct {
	Chat  string `json:"chat"`
	Title string `json:"title,omitempty"`
	Link  string `json:"link,omitempty"`
}

type salesGuideItem struct {
	Title   string `json:"title"`
	Body    string `json:"body"`
	Enabled bool   `json:"enabled"`
}

type salesCustomButton struct {
	Label   string `json:"label"`
	URL     string `json:"url,omitempty"`
	Text    string `json:"text,omitempty"`
	Enabled bool   `json:"enabled"`
}

type salesScheduledBroadcast struct {
	ID        string `json:"id"`
	Audience  string `json:"audience"`
	Text      string `json:"text"`
	SendAt    int64  `json:"send_at"`
	SentAt    int64  `json:"sent_at,omitempty"`
	SentCount int    `json:"sent_count,omitempty"`
	// Round 14: recipients not yet queued because the broadcast
	// queue cap was hit. They are retried on later passes instead
	// of being silently dropped while SentAt claimed completion;
	// DroppedCount mirrors len(PendingIDs) for honest reporting.
	PendingIDs   []int64 `json:"pending_ids,omitempty"`
	DroppedCount int     `json:"dropped_count,omitempty"`
}

// salesShopConfig is the operator's shop configuration. The extended
// fields mirror the host panel's bot web panel (Faoxima tree): every
// page there edits this one record and the bot runtime reads it, so a
// save in the web panel changes the live bot. Pointer bools are
// default-on switches (nil = on, preserving pre-1.0.35 behaviour).
type salesShopConfig struct {
	Gateways        map[string]*salesGatewayConfig `json:"gateways,omitempty"`
	ReferralPercent int                            `json:"referral_percent,omitempty"`
	WalletDisabled  bool                           `json:"wallet_disabled,omitempty"`

	ExtraAdmins []int64           `json:"extra_admins,omitempty"`
	Features    map[string]bool   `json:"features,omitempty"`
	AntispamMax int               `json:"antispam_max,omitempty"`
	AntispamWin int               `json:"antispam_window,omitempty"`
	Reactions   map[string]string `json:"reactions,omitempty"`
	// MessageEffects: section -> Telegram message_effect_id
	// ("off" disables, absent = default; see sales_bot_effects.go).
	MessageEffects map[string]string `json:"message_effects,omitempty"`
	PauseDNS       bool              `json:"pause_dns,omitempty"`
	PausePanel     bool              `json:"pause_panel,omitempty"`
	PendingLimit   *int              `json:"pending_limit,omitempty"`
	ReminderDays   []int             `json:"reminder_days,omitempty"`
	DailyReport    *bool             `json:"daily_report,omitempty"`
	MiniAppOn      *bool             `json:"miniapp_enabled,omitempty"`
	MiniAppText    string            `json:"miniapp_button_text,omitempty"`
	// PanelTrialDays is a pointer (round 84): nil = never
	// configured (legacy default 1 day), explicit 0 = trial
	// DISABLED, >0 = that many days.
	PanelTrialDays *int `json:"panel_trial_days,omitempty"`
	PanelTrialCap  int  `json:"panel_trial_max_users,omitempty"`

	PayCard             *bool   `json:"pay_card,omitempty"`
	PayWallet           *bool   `json:"pay_wallet,omitempty"`
	MinCharge           int64   `json:"min_charge,omitempty"`
	MaxCharge           int64   `json:"max_charge,omitempty"`
	ChargeAmounts       []int64 `json:"charge_amounts,omitempty"`
	CardReviewMode      string  `json:"card_review_mode,omitempty"`
	CardAutoMinutes     int     `json:"card_auto_minutes,omitempty"`
	CardCashbackPercent int     `json:"card_cashback_percent,omitempty"`
	CardShowAfterFirst  bool    `json:"card_show_after_first,omitempty"`

	CampaignEnabled   bool   `json:"campaign_enabled,omitempty"`
	CampaignPercent   int    `json:"campaign_percent,omitempty"`
	CampaignTitle     string `json:"campaign_title,omitempty"`
	CampaignStartsAt  int64  `json:"campaign_starts_at,omitempty"`
	CampaignEndsAt    int64  `json:"campaign_ends_at,omitempty"`
	FirstBuyPercent   int    `json:"first_buy_percent,omitempty"`
	CapAlertRemaining int    `json:"cap_alert_remaining,omitempty"`

	TicketDepartments []string           `json:"ticket_departments,omitempty"`
	JoinChannels      []salesJoinChannel `json:"join_channels,omitempty"`
	ReportChat        string             `json:"report_chat,omitempty"`
	ReportTopics      map[string]int64   `json:"report_topics,omitempty"`
	Texts             map[string]string  `json:"texts,omitempty"`
	Education         []salesGuideItem   `json:"education,omitempty"`
	DonateURL         string             `json:"donate_url,omitempty"`

	MenuLayout     salesLayout         `json:"menu_layout,omitempty"`
	ProfileLayout  salesLayout         `json:"profile_layout,omitempty"`
	CustomButtons  []salesCustomButton `json:"custom_buttons,omitempty"`
	ButtonStyle    string              `json:"button_style,omitempty"`
	ButtonStyles   map[string]string   `json:"button_styles,omitempty"`
	AccentColor    string              `json:"accent_color,omitempty"`
	LogoData       string              `json:"logo_data,omitempty"`
	PanelLogoData  string              `json:"panel_logo_data,omitempty"`
	BannerData     string              `json:"banner_data,omitempty"`
	SectionBanners map[string]string   `json:"section_banners,omitempty"`

	TrustEnabled       bool   `json:"trust_enabled,omitempty"`
	TrustChat          string `json:"trust_chat,omitempty"`
	TrustTitle         string `json:"trust_title,omitempty"`
	TrustLink          string `json:"trust_link,omitempty"`
	TrustPostPurchases *bool  `json:"trust_post_purchases,omitempty"`
	TrustShowButton    *bool  `json:"trust_show_button,omitempty"`

	MiscReceiptToTopic bool  `json:"misc_receipt_to_topic,omitempty"`
	MiscGetLinkButton  *bool `json:"misc_get_link_button,omitempty"`
	MiscShowErrors     bool  `json:"misc_show_errors,omitempty"`

	Scheduled         []salesScheduledBroadcast `json:"scheduled_broadcasts,omitempty"`
	BulkRuns          map[string]salesBulkRun   `json:"bulk_runs,omitempty"`
	LastDailyReportAt int64                     `json:"last_daily_report_at,omitempty"`
	LastCapAlertAt    int64                     `json:"last_cap_alert_at,omitempty"`
}

type salesBulkRun struct {
	// Fingerprint binds the idempotency key to the exact batch
	// parameters (mode|amount|days): the same key replayed with
	// different parameters is a 409, never a silent resume/replay
	// of a different batch. Empty on pre-round-8 runs (adopted on
	// first resume, since their parameters were never recorded).
	Fingerprint string `json:"fingerprint,omitempty"`
	Charged     int    `json:"charged"`
	Extended    int    `json:"extended"`
	CreatedAt   int64  `json:"created_at"`
	// Crash-resume journal: users/subs already applied in this
	// batch, persisted after each one. A retry with the same
	// idempotency key resumes instead of re-charging everyone.
	DoneUsers []int64  `json:"done_users,omitempty"`
	DoneSubs  []string `json:"done_subs,omitempty"`
	// FailedSubs are renewals that did not land (round 80):
	// kept apart from DoneSubs so a resume with the same key
	// retries exactly them, and the run stays unfinished while
	// any remain.
	FailedSubs []string `json:"failed_subs,omitempty"`
	// FailedUsers are bulk charges that did not land (round 86),
	// the charge-side twin of FailedSubs: kept apart from
	// DoneUsers so a resume retries exactly them and the run
	// stays unfinished while any remain. An expected panel-mode
	// skip (no panel wallet) is done, never failed.
	FailedUsers []int64 `json:"failed_users,omitempty"`
	Finished    bool    `json:"finished,omitempty"`
}

// intPtr84 boxes an int for pointer shop fields.
func intPtr84(v int) *int { return &v }

func shopBool(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// featureOn: known features default on; an explicit false turns off.
func (c *salesShopConfig) featureOn(key string) bool {
	if c.Features == nil {
		return true
	}
	on, ok := c.Features[key]
	return !ok || on
}

func (c *salesShopConfig) ensure() {
	if c.Gateways == nil {
		c.Gateways = map[string]*salesGatewayConfig{}
	}
	if c.Features == nil {
		c.Features = map[string]bool{}
	}
	if c.Reactions == nil {
		c.Reactions = map[string]string{}
	}
	c.Reactions = sanitizeReactions(c.Reactions)
	if c.MessageEffects == nil {
		c.MessageEffects = map[string]string{}
	}
	c.MessageEffects = sanitizeMessageEffects(c.MessageEffects)
	if c.Texts == nil {
		c.Texts = map[string]string{}
	}
	if c.ButtonStyles == nil {
		c.ButtonStyles = map[string]string{}
	}
	if c.SectionBanners == nil {
		c.SectionBanners = map[string]string{}
	}
	if c.ReportTopics == nil {
		c.ReportTopics = map[string]int64{}
	}
	if c.ReferralPercent < 0 {
		c.ReferralPercent = 0
	}
	if c.ReferralPercent > 100 {
		c.ReferralPercent = 100
	}
	// Card receipt review policy (round 80, host parity): an
	// unknown/empty mode is manual review, never instant; a
	// zero/invalid auto delay means the 30-minute default, and
	// the delay is clamped to 1 minute .. 7 days.
	switch c.CardReviewMode {
	case "manual", "none", "auto":
	default:
		c.CardReviewMode = "manual"
	}
	if c.CardAutoMinutes <= 0 {
		c.CardAutoMinutes = 30
	} else if c.CardAutoMinutes > 10080 {
		c.CardAutoMinutes = 10080
	}
	// The tariff button/section was removed: silently drop its
	// remnants from stored configs (old menu layouts, texts,
	// banners, button styles) so an old layout never breaks or
	// resurrects a dead button.
	delete(c.Texts, "tariff_intro")
	delete(c.SectionBanners, "tariff")
	delete(c.ButtonStyles, "tariff")
	c.MenuLayout.Order = dropLayoutKey(c.MenuLayout.Order, "tariff")
	c.MenuLayout.Hidden = dropLayoutKey(c.MenuLayout.Hidden, "tariff")
}

// dropLayoutKey removes every occurrence of key, preserving order;
// the input slice is returned untouched when key is absent.
func dropLayoutKey(keys []string, key string) []string {
	found := false
	for _, k := range keys {
		if k == key {
			found = true
			break
		}
	}
	if !found {
		return keys
	}
	out := keys[:0]
	for _, k := range keys {
		if k != key {
			out = append(out, k)
		}
	}
	return out
}

func (rt *salesBotRuntime) shop() *salesShopConfig {
	rt.state.Shop.ensure()
	return &rt.state.Shop
}

func (rt *salesBotRuntime) walletEnabled() bool {
	return !rt.shop().WalletDisabled && shopBool(rt.shop().PayWallet, true) && rt.featureOn("wallet")
}

func (rt *salesBotRuntime) cardEnabled() bool { return shopBool(rt.shop().PayCard, true) }

func (rt *salesBotRuntime) topupLimits() (int64, int64) {
	lo, hi := int64(shopTopupMin), int64(shopTopupMax)
	if rt.shop().MinCharge > 0 {
		lo = rt.shop().MinCharge
	}
	if rt.shop().MaxCharge > 0 {
		hi = rt.shop().MaxCharge
	}
	if hi < lo {
		hi = lo // contradictory custom limits: the minimum wins
	}
	return lo, hi
}

// topupAmountText is the amount_invalid message with THIS shop's
// custom limits (round 14), not the built-in defaults.
func (rt *salesBotRuntime) topupAmountText(lang string) string {
	lo, hi := rt.topupLimits()
	return shopText(lang, fmt.Sprintf("مبلغ شارژ باید بین %s تا %s باشد.",
		sbFormatPrice(lo, lang), sbFormatPrice(hi, lang)),
		fmt.Sprintf("Top-up amount must be between %s and %s.",
			sbFormatPrice(lo, lang), sbFormatPrice(hi, lang)))
}

// checkoutErrTextRT localises a checkout error with shop-specific
// values where the plain text would quote wrong numbers.
func (rt *salesBotRuntime) checkoutErrTextRT(lang, code string) string {
	if code == "amount_invalid" {
		return rt.topupAmountText(lang)
	}
	return checkoutErrText(lang, code)
}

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

// salesPublicOrigin is the public HTTPS origin for the mini app
// and payment callbacks: the subscription/panel domain when one is
// configured, else — in IP mode with a valid shortlived
// certificate — https://<IP>:<panel-port>. Unlike the Telegram
// webhook this surface has no port whitelist, so any panel port
// works once the IP certificate is live. "" means no HTTPS origin
// exists yet and callers say so plainly.
func (ws *WebServer) salesPublicOrigin() string {
	if u, err := ws.salesBotWebhookURL(); err == nil {
		return strings.TrimSuffix(u, salesBotWebhookPath)
	}
	if ip, ok := ws.ipCertHTTPSReady(); ok {
		return ipOrigin(ip, ws.settings.WebPort)
	}
	return ""
}

const shopNoDomainFA = "برای مینی‌اپ و پرداخت آنلاین یا دامنهٔ HTTPS پنل (یا دامنهٔ اشتراک) را تنظیم کنید، یا در حالت IP صبر کنید گواهی IP صادر شود (پورت 80 باید باز باشد)؛ وضعیت گواهی در تنظیمات ← گواهی‌ها دیده می‌شود. توجه: مینی‌اپ روی https://IP ممکن است توسط تلگرام رد شود و دامنهٔ واقعی مطمئن‌تر است."
const shopNoDomainEN = "Set an HTTPS panel (or subscription) domain, or in IP mode wait for the IP certificate to be issued (port 80 must be open); see Settings → Certificates. Note: Telegram may reject a mini app on https://IP — a real domain is the reliable option."

func (rt *salesBotRuntime) miniAppURL() string {
	if !rt.bot.Enabled {
		return ""
	}
	origin := rt.ws.salesPublicOrigin()
	if origin == "" {
		return ""
	}
	return origin + salesBotWebhookPath + rt.ws.salesScopePathSuffix() + "?app=miniapp"
}

func (rt *salesBotRuntime) gatewayCallbackURL(gatewayID, orderID string) string {
	origin := rt.ws.salesPublicOrigin()
	if origin == "" {
		return ""
	}
	return origin + salesBotWebhookPath + rt.ws.salesScopePathSuffix() + "?pay=callback&gw=" + gatewayID + "&order=" + orderID
}

// gatewayWebhookURL is the panel webhook address the seller
// registers in a salesPanelWebhookGateways gateway's own panel:
// same callback endpoint without an order id (the order is
// resolved by gateway reference when the webhook lands). Round
// 14: it carries the reseller scope suffix exactly like
// gatewayCallbackURL — without it a reseller's BluPal/Variza/
// AtlasPay/Rialit/Residesh webhook landed on the MASTER bot,
// where its order/gateway config do not exist, and the payment
// never settled. The admin screen shows this same URL, so the
// displayed address is the scoped one the seller must register.
func (rt *salesBotRuntime) gatewayWebhookURL(gatewayID string) string {
	origin := rt.ws.salesPublicOrigin()
	if origin == "" {
		return ""
	}
	return origin + salesBotWebhookPath + rt.ws.salesScopePathSuffix() + "?pay=callback&gw=" + gatewayID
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

func walletTxnKey(userID int64, kind, orderID string) string {
	return strconv.FormatInt(userID, 10) + "|" + kind + "|" + orderID
}

// walletMove applies one ledger movement. A debit that would take
// the balance negative is refused whole (ok=false, nothing moves).
// The caller saves state; balance + ledger entry commit together.
func (rt *salesBotRuntime) walletMove(userID, delta int64, kind, orderID string) (int64, bool) {
	u := rt.walletUser(userID)
	// Idempotent credits: a settle retry after a save failure must
	// not credit the same order twice. Indexed lookup (round 15):
	// the old scan of the whole ledger per credit was O(n^2) in a
	// bulk charge. Round 71: an admin_adjust DEBIT with an
	// idempotency order id is seen-checked too — a retried
	// wallet_adjust must not deduct twice.
	if orderID != "" && (delta > 0 ||
		(delta < 0 && kind == "admin_adjust")) {
		switch kind {
		case "topup_card", "topup_online", "cashback", "commission", "gift", "admin_adjust":
			if rt.walletTxnSeen == nil {
				rt.walletTxnSeen = make(map[string]bool, len(rt.state.WalletTxns))
				// Round 69: a credit cancelled by its :rollback
				// row must not rebuild as seen, or a retry after
				// a save failure consumes the gift code without
				// crediting the wallet.
				rolledBack := map[string]bool{}
				for _, txn := range rt.state.WalletTxns {
					if strings.HasSuffix(txn.OrderID, ":rollback") {
						rolledBack[walletTxnKey(txn.TelegramUser, txn.Kind, strings.TrimSuffix(txn.OrderID, ":rollback"))] = true
					}
				}
				for _, txn := range rt.state.WalletTxns {
					// Round 71: admin_adjust debits rebuild
					// as seen too (see above).
					if txn.OrderID != "" && (txn.Delta > 0 ||
						(txn.Delta < 0 && txn.Kind == "admin_adjust")) &&
						!rolledBack[walletTxnKey(txn.TelegramUser, txn.Kind, txn.OrderID)] {
						rt.walletTxnSeen[walletTxnKey(txn.TelegramUser, txn.Kind, txn.OrderID)] = true
					}
				}
			}
			if rt.walletTxnSeen[walletTxnKey(userID, kind, orderID)] {
				return u.WalletBalance, true
			}
		}
	}
	if delta < 0 && u.WalletBalance+delta < 0 {
		return u.WalletBalance, false
	}
	if delta > 0 && u.WalletBalance > (1<<63-1)-delta {
		// Overflow would wrap the balance negative.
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
	if rt.walletTxnSeen != nil && orderID != "" {
		rt.walletTxnSeen[walletTxnKey(userID, kind, orderID)] = true
	}
	if delta > 0 && !rt.suppressWalletEvent {
		switch kind {
		case "topup_card", "topup_online", "gift", "commission", "cashback", "admin_adjust", "refund", "api_adjust":
			// Round 14: queued, flushed by saveState after commit.
			rt.queuePublicEvent("wallet.charged", map[string]any{
				"telegram_user_id": userID, "amount": delta,
				"balance": u.WalletBalance, "kind": kind, "order_id": orderID,
				"scope": rt.ws.salesScope,
			})
		}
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
		"topup_card":     {"شارژ کیف پول", "Wallet top-up"},
		"topup_online":   {"شارژ کیف پول (آنلاین)", "Wallet top-up (online)"},
		"purchase":       {"خرید اشتراک", "Subscription purchase"},
		"panel_purchase": {"خرید پنل", "Panel purchase"},
		"refund":         {"برگشت مبلغ", "Refund"},
		"commission":     {"پورسانت زیرمجموعه", "Referral commission"},
		"gift":           {"کد هدیه", "Gift code"},
		"admin_adjust":   {"اصلاح توسط مدیریت", "Admin adjustment"},
		"transfer_out":   {"انتقال موجودی", "Balance transfer out"},
		"transfer_in":    {"دریافت موجودی", "Balance transfer in"},
		"auto_renew":     {"تمدید خودکار", "Auto-renew"},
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

// --- split payment (wallet share + external share) -----------------------------
//
// Pay methods "wallet_online" / "wallet_card": when the balance
// covers part of the due, WalletUsed = min(balance, due) is debited
// at order creation and the gateway/card collects only the external
// share Price-WalletUsed. Wallet top-ups (kind "topup") and panel
// wallet charges (kind "panel_wallet") never split: paying a charge
// partly from the very balance being charged would be circular.
// Buying a panel (kind "panel") splits like a plan order.

func isSplitPayMethod(payMethod string) bool {
	return payMethod == "wallet_online" || payMethod == "wallet_card"
}

// orderExternalDue is the share the gateway/card must collect (and
// the callback must verify) for an order: the whole Price unless a
// wallet share was debited at creation.
func orderExternalDue(order *salesBotOrder) int64 {
	if order.WalletUsed >= order.Price {
		return 0
	}
	if order.WalletUsed < 0 {
		return order.Price
	}
	return order.Price - order.WalletUsed
}

// splitWalletShare is the wallet share for a due at the buyer's
// current balance: min(balance, due), never negative.
func splitWalletShare(balance, due int64) int64 {
	if balance <= 0 || due <= 0 {
		return 0
	}
	if balance > due {
		return due
	}
	return balance
}

// debitWalletShare debits the split wallet share for a just-created
// order and records it on the order. Caller saves state (the debit,
// its ledger entry and the order commit together). ok=false means
// nothing moved and the caller must drop the order.
func (rt *salesBotRuntime) debitWalletShare(u *salesBotUser, order *salesBotOrder, due int64) bool {
	share := splitWalletShare(u.WalletBalance, due)
	if share > 0 {
		kind := "purchase"
		if order.Kind == "panel" {
			kind = "panel_purchase"
		}
		if _, ok := rt.walletMove(u.ID, -share, kind, order.ID); !ok {
			return false
		}
	}
	order.WalletUsed = share
	order.WalletRefunded = false
	return true
}

// releaseWalletShare returns a debited wallet share to the buyer
// exactly once (rejection, gateway-create failure, refund). Caller
// saves state.
func (rt *salesBotRuntime) releaseWalletShare(order *salesBotOrder) int64 {
	if order.WalletUsed <= 0 || order.WalletRefunded {
		return 0
	}
	// Round 20: the refunded flag is set only after the money
	// actually moves. A refused walletMove leaves the share
	// un-refunded and MoneyPending set, so a retry/admin
	// review can still return it — the old order marked it
	// refunded first and silently kept the buyer's money.
	if _, ok := rt.walletMove(order.TelegramUserID, order.WalletUsed, "refund", order.ID); !ok {
		order.MoneyPending = true
		return 0
	}
	order.WalletRefunded = true
	return order.WalletUsed
}

// discardOrderAfterFailedStart drops a just-created order whose
// payment could not start, returning its wallet share first.
// When that return itself fails the order is KEPT pending with
// MoneyPending (round 20) instead of being deleted with the
// buyer's share still debited. Caller saves state.
func (rt *salesBotRuntime) discardOrderAfterFailedStart(order *salesBotOrder) {
	rt.releaseWalletShare(order)
	rt.releaseCouponUse(order)
	if order.WalletUsed > 0 && !order.WalletRefunded {
		order.Status = "pending"
		order.MoneyPending = true
		order.UpdatedAt = rt.now
		return
	}
	delete(rt.state.Orders, order.ID)
}

// refundPaidOrder returns an order's money to the buyer's wallet:
// the debited wallet share always (even when the external share was
// never paid, e.g. a rejected split card receipt or an abandoned
// split online payment the admin rejects), plus the external share
// when it was actually paid (Paid: verified online payment, or a
// card receipt the admin had approved before provisioning failed).
// Each share returns exactly once, so repeat calls return 0 and a
// full-wallet order refunds Price once, never twice. A top-up is
// never refunded here: its Price is the credit itself.
func (rt *salesBotRuntime) refundPaidOrder(order *salesBotOrder) int64 {
	if order.Price <= 0 || order.Kind == "topup" {
		return 0
	}
	var total int64
	externalDone := true
	if order.Paid && !order.ExternalRefunded {
		if external := orderExternalDue(order); external > 0 {
			if _, ok := rt.walletMove(order.TelegramUserID, external, "refund", order.ID); ok {
				order.ExternalRefunded = true
				total += external
			} else {
				// Round 20: keep Paid + MoneyPending so the
				// refund stays retryable/admin-visible.
				externalDone = false
				order.MoneyPending = true
			}
		} else {
			order.ExternalRefunded = true
		}
	}
	if externalDone {
		order.Paid = false
	}
	total += rt.releaseWalletShare(order)
	if externalDone && (order.WalletUsed <= 0 || order.WalletRefunded) {
		order.MoneyPending = false
	}
	return total
}

func (rt *salesBotRuntime) notifyWalletCredited(order *salesBotOrder) {
	lang := rt.langOf(order.TelegramUserID)
	u := rt.walletUser(order.TelegramUserID)
	rt.markEffect("topup")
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

// Code-guessing rate limit (round 9): at most 10 failed coupon or
// gift attempts per user per kind per hour, mirroring the host
// panel. The guard lives here, in the shared validation both the
// bot UI and the mini app call, so neither surface can be used to
// brute-force codes around the other. Failures are persisted in
// the state blob (CodeAttempts) because a runtime is rebuilt per
// update; successes never refund the budget, so interleaving a
// known-good code cannot reset it.
const (
	codeAttemptLimit  = 10
	codeAttemptWindow = 3600
	// miniAppIdemCap bounds stored mini-app idempotency records
	// (enforced in pruneSalesBotState on every save).
	miniAppIdemCap = 5000
)

func (rt *salesBotRuntime) codeAttemptsBlocked(kind string, userID int64) bool {
	attempts := rt.state.CodeAttempts[kind+":"+strconv.FormatInt(userID, 10)]
	fresh := 0
	for _, at := range attempts {
		if at > rt.now-codeAttemptWindow {
			fresh++
		}
	}
	return fresh >= codeAttemptLimit
}

func (rt *salesBotRuntime) recordCodeFailure(kind string, userID int64) {
	if rt.state.CodeAttempts == nil {
		rt.state.CodeAttempts = map[string][]int64{}
	}
	key := kind + ":" + strconv.FormatInt(userID, 10)
	kept := rt.state.CodeAttempts[key][:0]
	for _, at := range rt.state.CodeAttempts[key] {
		if at > rt.now-codeAttemptWindow {
			kept = append(kept, at)
		}
	}
	rt.state.CodeAttempts[key] = append(kept, rt.now)
	if rt.ws != nil {
		_ = rt.saveState()
	}
}

// couponDiscountFor validates a discount code against a list price
// and returns the discount. reason is a short code for localisation.
func (rt *salesBotRuntime) couponDiscountFor(code string, listPrice, userID int64) (int64, string) {
	if rt.codeAttemptsBlocked("coupon", userID) {
		return 0, "rate_limited"
	}
	fail := func(reason string) (int64, string) {
		// min_amount proves the code exists but is not a guess;
		// every other rejection spends guessing budget.
		if reason != "min_amount" {
			rt.recordCodeFailure("coupon", userID)
		}
		return 0, reason
	}
	c, ok := rt.state.Coupons[normalizeCouponCode(code)]
	if !ok || !c.Enabled {
		return fail("not_found")
	}
	if c.Kind == "gift" {
		return fail("is_gift")
	}
	if c.ExpiresAt > 0 && rt.now > c.ExpiresAt {
		return fail("expired")
	}
	if c.MaxUses > 0 && c.UsedCount >= c.MaxUses {
		return fail("exhausted")
	}
	if c.PerUserLimit > 0 && c.UsedBy[strconv.FormatInt(userID, 10)] >= c.PerUserLimit {
		return fail("per_user")
	}
	if c.MinAmount > 0 && listPrice < c.MinAmount {
		return fail("min_amount")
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
		return fail("not_found")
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
	case "rate_limited":
		return shopText(lang, "تلاش‌های ناموفق زیاد شده؛ یک ساعت دیگر دوباره امتحان کنید.", "Too many failed attempts; try again in an hour.")
	case "wallet_failed":
		return shopText(lang, "شارژ کیف پول انجام نشد و کد هدیه مصرف نشده است؛ بعداً دوباره تلاش کنید یا به پشتیبانی پیام دهید.", "The wallet could not be credited and the gift code was not consumed; try again later or message support.")
	case "min_amount":
		return shopText(lang, "مبلغ سفارش برای این کد کم است.", "The order amount is too low for this code.")
	}
	return shopText(lang, "این کد معتبر نیست.", "This code is not valid.")
}

// planQuote is THE price computation for a plan order: only the
// single largest discount (coupon vs campaign vs first-buy, host
// parity) applies — discounts never stack.
// Display (bot screens, mini app) and charge (createPlanOrder, card
// createOrder) both go through it under salesBotMu, so the shown
// price and the charged price cannot diverge — campaign/first-buy
// used to display in the bot but never apply to online/wallet
// charges, and a 100% campaign displayed 0 while charging full.
type planQuote struct {
	ListPrice      int64
	CouponDiscount int64
	ExtraDiscount  int64 // campaign + first-buy part
	Discount       int64 // CouponDiscount + ExtraDiscount
	Due            int64
	ExtraPercent   int
	// CouponApplied: the coupon was the winning discount, so the
	// order must carry (and consume) the code. When campaign or
	// first-buy wins, the code is not consumed.
	CouponApplied bool
	// FirstBuyReserved: the first-buy percent actually contributed,
	// so the created order must hold the buyer's first-buy slot.
	FirstBuyReserved bool
}

// quotePlanDiscount quotes from an already-validated coupon amount
// (session display path, where per-user coupon limits are enforced
// again at creation).
func (rt *salesBotRuntime) quotePlanDiscount(userID, listPrice, couponDiscount int64) planQuote {
	if couponDiscount < 0 {
		couponDiscount = 0
	}
	if couponDiscount > listPrice {
		couponDiscount = listPrice
	}
	campaign := rt.campaignPercent()
	firstBuy := rt.firstBuyPercentFor(userID, "")
	campaignAmt := listPrice * int64(campaign) / 100
	firstAmt := listPrice * int64(firstBuy) / 100
	q := planQuote{ListPrice: listPrice}
	// Largest wins; ties keep coupon, then campaign, then
	// first-buy (host _effective_off order).
	switch {
	case couponDiscount > 0 && couponDiscount >= campaignAmt && couponDiscount >= firstAmt:
		q.CouponDiscount = couponDiscount
		q.Discount = couponDiscount
		q.CouponApplied = true
	case campaignAmt > 0 && campaignAmt >= firstAmt:
		q.ExtraDiscount = campaignAmt
		q.ExtraPercent = campaign
		q.Discount = campaignAmt
	case firstAmt > 0:
		q.ExtraDiscount = firstAmt
		q.ExtraPercent = firstBuy
		q.Discount = firstAmt
		q.FirstBuyReserved = true
	}
	if q.Discount > listPrice {
		q.Discount = listPrice
	}
	q.Due = listPrice - q.Discount
	return q
}

// quotePlan validates the coupon (if any) and quotes the full
// price. reason is the coupon rejection code, "" on success. The
// mini app quotes through this too, so its displayed due is the
// charged due.
func (rt *salesBotRuntime) quotePlan(userID, listPrice int64, couponCode string) (planQuote, string) {
	var couponDiscount int64
	if couponCode != "" {
		d, reason := rt.couponDiscountFor(couponCode, listPrice, userID)
		if reason != "" {
			return planQuote{}, reason
		}
		couponDiscount = d
	}
	return rt.quotePlanDiscount(userID, listPrice, couponDiscount), ""
}

// sessionDiscount is the discount the checkout session currently
// carries (revalidated against the live coupon every time, so a
// code disabled mid-checkout stops applying).
func (rt *salesBotRuntime) sessionDiscount(sess salesBotSession, listPrice int64) int64 {
	return rt.quotePlanDiscount(sess.UserID, listPrice, rt.couponDiscount(sess, listPrice)).Discount
}

func (rt *salesBotRuntime) couponDiscount(sess salesBotSession, listPrice int64) int64 {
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
	if rt.codeAttemptsBlocked("gift", u.ID) {
		return 0, "rate_limited"
	}
	fail := func(reason string) (int64, string) {
		rt.recordCodeFailure("gift", u.ID)
		return 0, reason
	}
	c, ok := rt.state.Coupons[normalizeCouponCode(code)]
	if !ok || !c.Enabled {
		return fail("not_found")
	}
	if c.Kind != "gift" {
		return fail("is_discount")
	}
	if c.ExpiresAt > 0 && rt.now > c.ExpiresAt {
		return fail("expired")
	}
	// Legacy gift codes minted without caps (web panel before
	// round 9) are still bounded at redemption: one total use
	// when MaxUses is unset, one per user always. A gift code is
	// money; "unlimited" is never honoured for it.
	maxUses := c.MaxUses
	if maxUses < 1 {
		maxUses = 1
	}
	if c.UsedCount >= maxUses {
		return fail("exhausted")
	}
	if c.UsedBy[strconv.FormatInt(u.ID, 10)] >= 1 {
		return fail("per_user")
	}
	if c.UsedBy == nil {
		c.UsedBy = map[string]int{}
	}
	// Round 31: credit first and check it. A refused walletMove
	// (balance overflow) must not consume the code or report a
	// success that never landed in the wallet.
	if _, ok := rt.walletMove(u.ID, c.Value, "gift",
		"gift:"+normalizeCouponCode(code)+":"+strconv.Itoa(c.UsedCount+1)); !ok {
		return 0, "wallet_failed"
	}
	c.UsedCount++
	c.UsedBy[strconv.FormatInt(u.ID, 10)]++
	if err := rt.saveState(); err != nil {
		// Round 66: roll back in memory (transfer parity).
		// Leaving the mutation let the miniapp idempotency
		// defer persist it on its own save while the buyer
		// saw an error; retry then read exhausted/per_user.
		c.UsedCount--
		c.UsedBy[strconv.FormatInt(u.ID, 10)]--
		rt.walletMove(u.ID, -c.Value, "gift",
			"gift:"+normalizeCouponCode(code)+":"+
				strconv.Itoa(c.UsedCount+1)+":rollback")
		if rt.walletTxnSeen != nil {
			delete(rt.walletTxnSeen, walletTxnKey(u.ID,
				"gift", "gift:"+normalizeCouponCode(code)+
					":"+strconv.Itoa(c.UsedCount+1)))
		}
		return 0, "save_failed"
	}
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
// approved paid plan order. Round 68: the basis is the EXTERNAL
// share only (host parity). Full-Price basis plus card cashback
// made a money loop: wallet-funded buys minted fresh commission
// that could be transferred back and spent again.
// Caller saves state.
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
	external := orderExternalDue(order)
	if external <= 0 {
		return
	}
	amount := external * percent / 100
	if amount <= 0 {
		return
	}
	if amount > external {
		amount = external
	}
	// Round 31: only mark credited (and notify) when the money
	// actually moved; a refused credit stays retryable instead
	// of a false "commission added" with nothing in the wallet.
	if _, ok := rt.walletMove(buyer.ReferrerID, amount, "commission", order.ID); !ok {
		return
	}
	order.CommissionAmount = amount
	order.CommissionCredited = true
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
	Department     string           `json:"department,omitempty"`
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

// Ticket caps, shared by every surface that creates or replies to
// a ticket (bot, mini-app, panel, Public API): at most 20 open
// tickets per buyer and 200 messages per ticket. Enforced in the
// shared create/reply helpers below so no surface can spam the
// state blob (rewritten whole on every save) or the admin alerts;
// a refused create/reply saves nothing and notifies nobody.
const (
	ticketTextMaxRunes   = 2000
	ticketOpenPerUserMax = 20
	ticketMessagesMax    = 200
)

var (
	errTicketOpenLimit    = errors.New("too many open tickets for this user")
	errTicketMessageLimit = errors.New("ticket message limit reached")
)

// appendTicketMessage appends one message under the per-ticket
// cap. Callers own status/save/notify, and must skip all three
// when this refuses.
func appendTicketMessage(t *salesTicket, from, text string, at int64) error {
	if len(t.Messages) >= ticketMessagesMax {
		return errTicketMessageLimit
	}
	t.Messages = append(t.Messages, salesTicketMsg{From: from, Text: text, At: at})
	t.UpdatedAt = at
	return nil
}

func (rt *salesBotRuntime) createTicket(u *salesBotUser, text string) *salesTicket {
	return rt.createTicketDept(u, text, "")
}

func (rt *salesBotRuntime) createTicketDept(u *salesBotUser, text, department string) *salesTicket {
	t, _ := rt.createTicketDeptErr(u, text, department)
	return t
}

// createTicketDeptErr persists before announcing: a failed save
// returns the error and sends no event/notification for a ticket
// that does not exist in the store.
func (rt *salesBotRuntime) createTicketDeptErr(u *salesBotUser, text, department string) (*salesTicket, error) {
	open := 0
	for _, existing := range rt.state.Tickets {
		if existing != nil && existing.TelegramUserID == u.ID &&
			existing.Status != "closed" {
			open++
		}
	}
	if open >= ticketOpenPerUserMax {
		return nil, errTicketOpenLimit
	}
	rt.state.NextTicketID++
	t := &salesTicket{
		ID: rt.state.NextTicketID, TelegramUserID: u.ID, Username: u.Username,
		Messages: []salesTicketMsg{{From: "buyer", Text: text, At: rt.now}},
		Status:   "open", Department: department, CreatedAt: rt.now, UpdatedAt: rt.now,
	}
	rt.state.Tickets[strconv.FormatInt(t.ID, 10)] = t
	if err := rt.saveState(); err != nil {
		delete(rt.state.Tickets, strconv.FormatInt(t.ID, 10))
		return nil, err
	}
	rt.ws.emitPublicEvent("ticket.created", map[string]any{
		"id": t.ID, "telegram_user_id": t.TelegramUserID, "department": t.Department,
	})
	rt.notifyAdminTicket(t)
	return t, nil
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
	rt.reportToGroup("ticket", fmt.Sprintf("🎫 تیکت #%d (%s)", t.ID, t.Department))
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

// --- awaiting-payment expiry ------------------------------------------------------------

// awaitingPaymentTTLSeconds bounds an unpaid online order. Past it
// the order is rejected and everything it held is released: the
// coupon use, the debited wallet share, the pending-limit slot and
// the first-buy reservation (round 7 — awaiting_payment never
// expired, locking all four forever).
const awaitingPaymentTTLSeconds = 3600

// maxOrderPaymentLifetimeSeconds caps an order's TOTAL
// payment window from creation (round 84): continue-payment
// may mint a fresh link inside it, but each mint used to
// reset PaymentExpiresAt to now+TTL, so an order (and its
// coupon/wallet-share/first-buy holds) could live forever.
const maxOrderPaymentLifetimeSeconds = 24 * 3600

// orderPaymentDeadlineFor is the deadline a (re)started
// online payment gets: now+TTL, never past creation+cap.
func orderPaymentDeadlineFor(order *salesBotOrder, now int64) int64 {
	deadline := now + awaitingPaymentTTLSeconds
	if order != nil && order.CreatedAt > 0 {
		if cap := order.CreatedAt + maxOrderPaymentLifetimeSeconds; deadline > cap {
			deadline = cap
		}
	}
	return deadline
}

func (o *salesBotOrder) paymentDeadline() int64 {
	if o.PaymentExpiresAt > 0 {
		return o.PaymentExpiresAt
	}
	if o.CreatedAt > 0 {
		return o.CreatedAt + awaitingPaymentTTLSeconds
	}
	return 0
}

// expireAwaitingOrder atomically rejects one expired awaiting
// order and releases its holds exactly once (status transition +
// CouponCounted/WalletRefunded flags make repeats no-ops). Caller
// holds salesBotMu and saves state.
func (rt *salesBotRuntime) expireAwaitingOrder(order *salesBotOrder) bool {
	if order.Status != "awaiting_payment" || order.Paid {
		return false
	}
	if deadline := order.paymentDeadline(); deadline == 0 || rt.now < deadline {
		return false
	}
	order.Status = "rejected"
	order.RejectReason = "payment_expired"
	order.DecidedBy = "system"
	order.DecidedAt = rt.now
	order.UpdatedAt = rt.now
	rt.releaseCouponUse(order)
	// External share was never verified paid; refundPaidOrder
	// returns only the debited wallet share here.
	rt.refundPaidOrder(order)
	return true
}

// expireAwaitingPayments sweeps every expired awaiting order,
// saves once, and notifies buyers outside the lock (the sends run
// in a goroutine on captured values; telegramCall has its own
// timeout). Caller holds salesBotMu. Returns how many expired.
func (rt *salesBotRuntime) expireAwaitingPayments() int {
	var expired []*salesBotOrder
	for _, o := range rt.state.Orders {
		if rt.expireAwaitingOrder(o) {
			expired = append(expired, o)
		}
	}
	if len(expired) == 0 {
		return 0
	}
	rt.saveState()
	ws, token := rt.ws, rt.bot.Token
	type notice struct {
		chatID int64
		text   string
	}
	notices := make([]notice, 0, len(expired))
	for _, o := range expired {
		if o.TelegramUserID == 0 {
			continue
		}
		lang := rt.langOf(o.TelegramUserID)
		notices = append(notices, notice{o.TelegramUserID, shopText(lang,
			"⏰ مهلت پرداخت آنلاین سفارش "+sbOrderCode(o.ID)+" تمام شد و سفارش لغو شد؛ سهم کیف پول (اگر کم شده بود) برگشت. می‌توانید دوباره خرید کنید.",
			"⏰ The online payment window for order "+sbOrderCode(o.ID)+" expired and the order was cancelled; any wallet share was returned. You can buy again.")})
	}
	if len(notices) > 0 && token != "" {
		go func() {
			for _, n := range notices {
				_ = ws.telegramCall(context.Background(), token, "sendMessage",
					map[string]any{"chat_id": n.chatID, "text": n.text}, nil)
			}
		}()
	}
	return len(expired)
}

// orderLatePaymentRefundable reports whether a verified gateway
// payment for this order must land in the buyer's wallet instead
// of provisioning: the order is dead (rejected — expired OR
// manually rejected by the admin while awaiting payment, round
// 13), it really went through a gateway, and the external share
// has not already been returned. A manually rejected
// awaiting_payment order used to strand a later verified payment:
// the callback only recognised payment_expired. The wallet share
// was already returned at rejection/expiry, so only the external
// share is credited, exactly once (ExternalRefunded).
func orderLatePaymentRefundable(order *salesBotOrder) bool {
	return order != nil && order.Status == "rejected" &&
		order.GatewayID != "" && !order.ExternalRefunded &&
		orderExternalDue(order) > 0
}

// settleLateExpiredPayment handles a verified gateway payment that
// landed after the order died (expiry or manual rejection): the
// subscription is NOT provisioned from a dead order, but the money
// is never stranded — the external share is credited to the
// buyer's wallet exactly once (the wallet share already returned
// at rejection/expiry).
func (rt *salesBotRuntime) settleLateExpiredPayment(order *salesBotOrder, txID string) error {
	if !orderLatePaymentRefundable(order) {
		return fmt.Errorf("order not awaiting payment")
	}
	order.Paid, order.PaidAt = true, rt.now
	order.GatewayTxID = txID
	external := orderExternalDue(order)
	if external > 0 {
		if _, ok := rt.walletMove(order.TelegramUserID, external, "refund", order.ID); !ok {
			// Round 20: refund refused — stay refundable
			// (ExternalRefunded false) and admin-visible
			// instead of claiming the money returned.
			order.MoneyPending = true
			order.UpdatedAt = rt.now
			_ = rt.saveState()
			return fmt.Errorf("wallet refund could not be applied; order kept for admin review")
		}
	}
	order.ExternalRefunded = true
	order.MoneyPending = false
	order.UpdatedAt = rt.now
	if err := rt.saveState(); err != nil {
		return err
	}
	lang := rt.langOf(order.TelegramUserID)
	_ = rt.sendHTML(order.TelegramUserID, shopText(lang,
		"⏰ پرداخت سفارش "+sbOrderCode(order.ID)+" بعد از لغو سفارش رسید؛ مبلغ پرداختی به کیف پول شما برگشت و می‌توانید دوباره خرید کنید.",
		"⏰ Payment for order "+sbOrderCode(order.ID)+" arrived after the order was cancelled; the amount was returned to your wallet and you can buy again."),
		inlineKeyboard(sbMainRow(lang)))
	return nil
}

// dupRefundOutcome is the result of refundDuplicateApprovedPayment.
type dupRefundOutcome int

const (
	// dupRefundNone: not a proven second payment (same/empty tx,
	// no recorded tx to differ from, or nothing external to return).
	dupRefundNone dupRefundOutcome = iota
	// dupRefundRefunded: the extra external share just landed in
	// the buyer's wallet.
	dupRefundRefunded
	// dupRefundAlready: this tx's extra share was already returned
	// (repeat callback) — a no-op success, never a second credit.
	dupRefundAlready
	// dupRefundPending: verified extra money could not be returned
	// automatically; MoneyPending + admin alert, buyer told the
	// payment is under review.
	dupRefundPending
)

// refundDuplicateApprovedPayment handles a verified gateway payment
// whose tx differs from the tx that settled an already-approved
// order (round 86): the buyer paid a second live link for the same
// order, so the extra external share returns to their wallet —
// the same tombstone-ledger mechanism as the late-payment refund
// (settleLateExpiredPayment / refundToMasterWallet), keyed by the
// duplicate tx so a repeat callback with the same tx credits
// nothing twice. The recorded GatewayTxID is never overwritten:
// it names the payment that provisioned the order. A callback
// with the original tx (or no tx, or an order with no recorded tx
// to prove a second payment against) is dupRefundNone and stays
// the old already-confirmed no-op. Caller holds salesBotMu and
// has already verified the payment server-to-server.
func (rt *salesBotRuntime) refundDuplicateApprovedPayment(order *salesBotOrder, txID string) dupRefundOutcome {
	if order == nil || order.Status != "approved" || txID == "" ||
		order.GatewayTxID == "" ||
		gatewayTxSame(order.GatewayID, order.GatewayTxID, txID) {
		return dupRefundNone
	}
	external := orderExternalDue(order)
	if external <= 0 {
		return dupRefundNone
	}
	tombstone := order.ID + ":dup-refund:" + txID
	for _, txn := range rt.state.WalletTxns {
		if txn.TelegramUser == order.TelegramUserID && txn.Kind == "refund" &&
			txn.OrderID == tombstone {
			return dupRefundAlready
		}
	}
	pending := func(reason string) dupRefundOutcome {
		// Alert admins once, on the transition into review;
		// repeat callbacks must not spam them.
		alert := !order.MoneyPending
		order.MoneyPending = true
		order.UpdatedAt = rt.now
		_ = rt.saveState()
		rt.noteError("duplicate payment on order %s held for review: %s",
			sbOrderCode(order.ID), reason)
		if alert {
			text := "⚠️ <b>پرداخت دوم روی سفارش تأییدشده</b>\n\n" +
				"کد سفارش: <code>" + sbOrderCode(order.ID) + "</code>\n" +
				"💰 مبلغ اضافه: <b>" + sbFormatPrice(external, "fa") + "</b>\n" +
				"برگشت خودکار به کیف پول خریدار انجام نشد؛ سفارش برای بررسی دستی علامت خورد."
			for _, target := range rt.alertTargets() {
				_ = rt.sendHTML(target, text, nil)
			}
		}
		return dupRefundPending
	}
	// The same tx already settled a different order on this
	// gateway: it cannot also be this order's extra payment, so
	// never auto-refund it here.
	for _, other := range rt.state.Orders {
		if other == nil || other.ID == order.ID || other.GatewayTxID == "" {
			continue
		}
		if other.GatewayID != "" && order.GatewayID != "" &&
			other.GatewayID != order.GatewayID {
			continue
		}
		if gatewayTxSame(order.GatewayID, other.GatewayTxID, txID) {
			return pending("tx already settled another order")
		}
	}
	if _, ok := rt.walletMove(order.TelegramUserID, external, "refund", tombstone); !ok {
		return pending("wallet refund could not be applied")
	}
	order.MoneyPending = false
	order.UpdatedAt = rt.now
	if err := rt.saveState(); err != nil {
		// The credit + tombstone stay in memory (a repeat callback
		// sees the tombstone and credits nothing twice, and the
		// next save persists both); tell the buyer it is under
		// review instead of claiming a saved refund.
		rt.noteError("duplicate payment refund save failed for order %s: %v",
			sbOrderCode(order.ID), err)
		return dupRefundPending
	}
	lang := rt.langOf(order.TelegramUserID)
	_ = rt.sendHTML(order.TelegramUserID, shopText(lang,
		"✅ پرداخت دوم سفارش "+sbOrderCode(order.ID)+" تأیید شد؛ چون این سفارش قبلاً پرداخت شده بود، مبلغ اضافه به کیف پول شما برگشت.",
		"✅ A second payment for order "+sbOrderCode(order.ID)+" was confirmed; since the order was already paid, the extra amount was returned to your wallet."),
		inlineKeyboard(sbMainRow(lang)))
	return dupRefundRefunded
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
	case code == "price_changed":
		return shopText(lang, "قیمت یا مبلغ از وقتی دیدید تغییر کرده؛ صفحه تازه شد، دوباره بررسی و پرداخت کنید.", "The price/amount changed since it was quoted; the page was refreshed, please review and pay again.")
	case code == "balance_changed":
		return shopText(lang, "موجودی کیف پول از وقتی سهم‌ها را دیدید تغییر کرده؛ صفحه را تازه کنید و دوباره انتخاب کنید.", "Your wallet balance changed since the shares were quoted; refresh and choose again.")
	case code == "save_failed_retry":
		return shopText(lang, "⚠️ ثبت پرداخت کامل نشد و لینک پرداختی صادر نشد؛ مبلغی از شما گرفته نشده است. چند لحظه صبر کنید و دوباره تلاش کنید.", "⚠️ The payment could not be registered and no pay link was issued; no money was taken. Wait a moment and try again.")
	case code == "online_unavailable":
		return shopText(lang, "پرداخت آنلاین در حال حاضر فعال نیست.", "Online payment is not available right now.")
	case code == "already_paid":
		// Round 86: continue-payment on an already-paid order.
		return shopText(lang, "✅ پرداخت این سفارش قبلاً انجام شده است؛ نیازی به پرداخت دوباره نیست.", "✅ This order is already paid; no second payment is needed.")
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
	case code == "receipt_save_failed":
		return shopText(lang, "⚠️ رسید شما ذخیره نشد و سفارشی ثبت نشده است؛ مبلغی از کیف پول کم نشده. چند لحظه صبر کنید و رسید را دوباره بفرستید. اگر پول را کارت‌به‌کارت کرده‌اید و باز هم خطا دیدید، به پشتیبانی همین ربات پیام بدهید.", "⚠️ Your receipt could not be saved and no order was registered; nothing was deducted from your wallet. Wait a moment and send the receipt again. If you already transferred the money and it still fails, message this bot's support.")
	case code == "no_node":
		return ownNodeWarningText(lang)
	case code == "join_required":
		return shopText(lang, "📣 برای ثبت سفارش، اول عضو کانال‌های اجباری شوید و بعد دوباره تلاش کنید؛ مبلغی از شما گرفته نشده است.", "📣 Join the required channels first, then try again; no money was taken.")
	case code == "panel_cap_reached":
		return shopText(lang, "ظرفیت فروش پنل در حال حاضر پر است؛ مبلغی از شما گرفته نشده است. بعداً دوباره تلاش کنید یا به پشتیبانی پیام دهید.", "Panel sales capacity is full right now; no money was taken. Try again later or message support.")
	case code == "receipt_required":
		return shopText(lang, "رسید پرداخت را وارد کنید.", "Enter the payment receipt.")
	case code == "card_missing":
		return sbTr(lang, "card_missing")
	case code == "panel_manual":
		return shopText(lang, "پنل شما دستی است و کیف پول ندارد؛ برای ادامهٔ سرویس از بخش پنل آن را تمدید کنید. مبلغی از شما گرفته نشده است.", "Your panel is Manual and has no wallet; renew it from the panel section to continue service. No money was taken.")
	case code == "panel_disabled":
		return shopText(lang, "پنل شما غیرفعال است؛ خرید یا شارژ پنل ممکن نیست. برای فعال‌سازی با پشتیبانی همین ربات در تماس باشید؛ مبلغی از شما گرفته نشده است.", "Your panel is disabled; buying or charging it is not possible. Contact this bot's support to re-enable it; no money was taken.")
	case code == "ticket_open_limit":
		return shopText(lang, "تعداد تیکت‌های باز شما به سقف رسیده است؛ اول یکی از تیکت‌های قبلی را ببندید یا منتظر پاسخ بمانید.", "You already have the maximum number of open tickets; close an earlier ticket or wait for a reply first.")
	case code == "ticket_message_limit":
		return shopText(lang, "این تیکت به سقف پیام رسیده است؛ برای ادامه یک تیکت تازه باز کنید.", "This ticket reached its message limit; open a new ticket to continue.")
	case code == "no_sub":
		return sbTr(lang, "no_subs")
	case code == "state_unavailable":
		return shopText(lang, "ذخیره انجام نشد؛ تغییری ثبت نشده است. چند لحظه دیگر دوباره تلاش کنید.", "Saving failed; nothing was changed. Please try again in a moment.")
	case code == "paused":
		// Round 81: pause is enforced at order creation, not
		// only when rendering menus -- a stale button or a
		// direct mini-app request must not buy through it.
		return shopText(lang, "⏸ فروش موقتاً متوقف است؛ کمی بعد دوباره سر بزنید.", "⏸ Sales are paused for now; please check back soon.")
	}
	return sbTr(lang, "plan_unavailable")
}

// newShopOrder builds and stores an order with coupon accounting.
// Caller saves state (or settlePaidOrder does).
func (rt *salesBotRuntime) newShopOrder(u *salesBotUser, kind string, plan service.SalesPlan,
	clientID, couponCode string, quote planQuote, payMethod string) *salesBotOrder {
	appliedCode := ""
	if quote.CouponApplied {
		appliedCode = couponCode
	}
	order := &salesBotOrder{
		ID: sbRandomHex(12), Kind: kind, TelegramUserID: u.ID, Username: u.Username,
		PlanID: plan.ID, Profile: plan.ProfilePlan,
		Price: quote.Due, ListPrice: plan.Price,
		DiscountCode: appliedCode, DiscountAmount: quote.Discount,
		FirstBuyReserved: quote.FirstBuyReserved,
		PayMethod:        payMethod, Days: plan.Days, Months: plan.Months, QuotaGB: plan.TrafficGB,
		TrafficReset: plan.TrafficReset, PanelClientID: clientID,
		MaxClients: plan.EffectiveMaxClients(rt.ws.salesScope != ""),
		CreatedAt:  rt.now, UpdatedAt: rt.now,
	}
	if kind == "topup" {
		order.Price = plan.Price
		order.ListPrice = plan.Price
		order.Days, order.Months, order.QuotaGB, order.PlanID, order.Profile = 0, 0, 0, "", ""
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
	if rt.state.loadErr != nil {
		return rt.state.loadErr
	}
	if order.Status == "approved" {
		return nil
	}
	if isPanelOrderKind(order.Kind) {
		if err := rt.settlePanelOrder(order); err != nil {
			order.Status = "pending"
			order.UpdatedAt = rt.now
			rt.saveState()
			rt.notifyAdminOrder(order)
			return err
		}
		rt.afterOrderApproved(order)
		return rt.saveState()
	}
	if order.Kind == "gateway_test" {
		// Gateway probe from the web panel (1,000 Toman, or
		// Rialit's 50,000 minimum): paying it proves the
		// gateway + callback work; nothing is credited.
		order.Status = "approved"
		order.UpdatedAt = rt.now
		if err := rt.saveState(); err != nil {
			return err
		}
		for _, id := range rt.alertTargets() {
			_ = rt.send(id, fmt.Sprintf("✅ تست درگاه %s موفق بود (%s تومان).", order.GatewayID, gwComma(order.Price)), nil)
		}
		return nil
	}
	if order.Kind == "topup" {
		kind := "topup_online"
		if order.PayMethod == "card" {
			kind = "topup_card"
		}
		// Round 20: credit first; a refused walletMove keeps
		// the paid order pending for admin review/retry
		// instead of approving an uncredited charge.
		if _, ok := rt.walletMove(order.TelegramUserID, order.Price, kind, order.ID); !ok {
			order.Status = "pending"
			order.MoneyPending = true
			order.UpdatedAt = rt.now
			_ = rt.saveState()
			rt.notifyAdminOrder(order)
			return fmt.Errorf("wallet top-up could not be applied; order kept for admin review")
		}
		order.Status = "approved"
		order.MoneyPending = false
		order.UpdatedAt = rt.now
		rt.afterOrderApproved(order)
		if err := rt.saveState(); err != nil {
			return err
		}
		rt.notifyWalletCredited(order)
		return nil
	}
	order.Status = "provisioning"
	order.UpdatedAt = rt.now
	if err := rt.saveState(); err != nil {
		return err
	}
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
	rt.afterOrderApproved(order)
	if err := rt.saveState(); err != nil {
		return err
	}
	buyerLang := rt.langOf(order.TelegramUserID)
	readyKey := "sub_ready"
	if order.Kind == "renewal" {
		readyKey = "sub_renewed"
	}
	_ = rt.sendDelivery(order.TelegramUserID, buyerLang, readyKey,
		order.Profile, order.Months, order.Days, order.QuotaGB, sub, client)
	return nil
}

// provisioningStuckAfterSecs is how long a paid order may sit in
// "provisioning" before the recovery sweep retries it. Every
// provisioning path runs under salesBotMu, so a provisioning order
// observed under that lock is not actively provisioning in this
// process; the age floor is belt-and-braces against any path that
// ever provisions without the lock.
const provisioningStuckAfterSecs = 120

// provisioningRecoveryBatch bounds one sweep per scope so a backlog
// cannot hold salesBotMu for an unbounded provisioning run.
const provisioningRecoveryBatch = 5

// stuckProvisioningOrder reports whether o is a paid plan order
// stranded in provisioning (crash/restart between the durable
// claim and the approved save, or a failed final save).
func stuckProvisioningOrder(o *salesBotOrder, now int64) bool {
	if o == nil || o.Status != "provisioning" || !o.Paid {
		return false
	}
	switch o.Kind {
	case "new", "renewal", "":
	default:
		return false
	}
	since := o.UpdatedAt
	if since == 0 {
		since = o.CreatedAt
	}
	return since > 0 && now-since >= provisioningStuckAfterSecs
}

// recoverStuckProvisioning retries stranded provisioning orders
// (round 10): before this sweep only an admin re-approving by hand
// could finish one, so a crash mid-provisioning left a paid buyer
// with nothing until someone noticed. Safe to retry:
// provisionOrder is idempotent (note marker for a new client,
// PreExpiry for a renewal), settlePaidOrder delivers and runs the
// post-approval hooks once, and a provisioning failure falls back
// to pending + admin notice (Paid stays set, so rejection
// refunds) instead of staying stuck. Caller holds salesBotMu.
// Returns how many orders reached approved.
func (rt *salesBotRuntime) recoverStuckProvisioning() int {
	if rt.state.loadErr != nil {
		return 0
	}
	var stuck []*salesBotOrder
	for _, o := range rt.state.Orders {
		if stuckProvisioningOrder(o, rt.now) {
			stuck = append(stuck, o)
		}
	}
	sort.Slice(stuck, func(i, j int) bool {
		if stuck[i].UpdatedAt != stuck[j].UpdatedAt {
			return stuck[i].UpdatedAt < stuck[j].UpdatedAt
		}
		return stuck[i].ID < stuck[j].ID
	})
	if len(stuck) > provisioningRecoveryBatch {
		stuck = stuck[:provisioningRecoveryBatch]
	}
	recovered := 0
	for _, o := range stuck {
		if err := rt.settlePaidOrder(o); err != nil {
			rt.noteError("provisioning recovery %s: %v", o.ID, err)
			continue
		}
		if o.Status == "approved" {
			recovered++
		}
	}
	return recovered
}

// startOnlinePayment creates the gateway payment for an awaiting
// order and stores the gateway reference. It returns the buyer
// redirect URL ("" for card-note gateways like Residesh) and the
// adapter's buyer note (exact payable amount / exact card).
func (rt *salesBotRuntime) startOnlinePayment(order *salesBotOrder, gatewayID string) (string, string, error) {
	def, ok := salesGatewayDefByID(gatewayID)
	cfg := rt.gatewayConfig(gatewayID)
	if !ok || cfg == nil || !cfg.Enabled || !cfg.configured(def) {
		return "", "", &checkoutError{"online_unavailable"}
	}
	callback := rt.gatewayCallbackURL(gatewayID, order.ID)
	if callback == "" {
		return "", "", &checkoutError{"https_required"}
	}
	// Split payment: the gateway collects only the external share;
	// the wallet share was already debited at order creation.
	external := orderExternalDue(order)
	if external <= 0 {
		return "", "", &checkoutError{"online_unavailable"}
	}
	// Snapshot the conversion rate from the SAME config the
	// create call prices with, before it runs (round 13): the
	// invoice amount is derived from this rate, so verify must
	// judge the callback against it even if the admin edits the
	// configured rate while the buyer is paying.
	rate, hasRate := gatewayConfiguredRate(cfg, gatewayID)
	payURL, ref, note, err := gatewayCreate(rt.ctx, def, cfg, external, order.ID, callback)
	if err != nil {
		return "", "", &checkoutError{"online_unavailable"}
	}
	order.GatewayID = gatewayID
	order.GatewayRef = ref
	if hasRate {
		order.GatewayRate = rate
	} else {
		order.GatewayRate = 0
	}
	order.Status = "awaiting_payment"
	order.PaymentExpiresAt = orderPaymentDeadlineFor(order, rt.now)
	order.UpdatedAt = rt.now
	if err := rt.saveState(); err != nil {
		// Round 20: the gateway invoice exists but its
		// reference could not be persisted. Handing out the
		// pay URL anyway would let the buyer pay an invoice
		// the callback can never match to this order — money
		// stranded at the gateway. Refuse with a retryable
		// error instead; the unpaid invoice simply expires
		// and a retry mints a fresh one.
		rt.noteError("startOnlinePayment save failed for order %s: %v", order.ID, err)
		return "", "", &checkoutError{"save_failed_retry"}
	}
	return payURL, note, nil
}

// createPlanOrder is the shared buy/renew checkout. payMethod:
// wallet|online|card, or the split wallet_online|wallet_card (the
// wallet share min(balance, due) is debited at creation and the
// gateway/card collects only the rest; a balance covering the whole
// due settles as a plain wallet payment, a zero balance as a plain
// external payment). For card, receiptText is required and the
// order waits for admin approval exactly like the bot flow. Returns
// the order and, for online payment, the redirect URL and note.
func (rt *salesBotRuntime) createPlanOrder(u *salesBotUser, kind string, plan service.SalesPlan,
	clientID, couponCode, payMethod, gatewayID, receiptText string) (*salesBotOrder, string, string, error) {
	if rt.state.loadErr != nil {
		return nil, "", "", &checkoutError{"plan_unavailable"}
	}
	if err := rt.checkJoinGateOrder(u.ID); err != nil {
		return nil, "", "", err
	}
	if rt.ws.ownNodeMissing() {
		// Own-mode shop with no node: refuse before any money
		// moves (round 18, Go4).
		return nil, "", "", &checkoutError{"no_node"}
	}
	if !sbValidPlan(plan) {
		return nil, "", "", &checkoutError{"plan_unavailable"}
	}
	if !rt.ws.dnsSellEnabled() {
		return nil, "", "", &checkoutError{"plan_unavailable"}
	}
	if rt.salesPaused(false) && !rt.isAdmin(u.ID) {
		return nil, "", "", &checkoutError{"paused"}
	}
	if kind != "renewal" && rt.planStockExhausted(plan) {
		return nil, "", "", &checkoutError{"plan_unavailable"}
	}
	if rt.ws.salesScope != "" && kind != "renewal" {
		// Reseller bot: caps + suspension gate before any money
		// moves. A missing/unreadable tenant fails closed (round
		// 14) — it used to skip the gate entirely.
		reseller, err := rt.ws.db.GetReseller(rt.ws.salesScope)
		if err != nil || reseller == nil {
			return nil, "", "", &checkoutError{"plan_unavailable"}
		}
		in := resellerClientInput{ProfilePlan: plan.ProfilePlan, TrafficLimitGB: plan.TrafficGB, MaxClients: plan.EffectiveMaxClients(true)}
		if nodes := rt.ws.allowedNodeIDsFor(reseller); len(nodes) > 0 {
			in.NodeID = nodes[0]
		}
		if err := rt.ws.checkResellerClientCaps(reseller, in, nil, rt.now); err != nil {
			return nil, "", "", &checkoutError{"plan_unavailable"}
		}
	}
	if kind != "renewal" {
		kind = "new"
		clientID = ""
	} else {
		sub, ok := rt.state.Subscriptions[clientID]
		if !ok || sub.TelegramUserID != u.ID || rt.clientFor(sub) == nil {
			return nil, "", "", &checkoutError{"no_sub"}
		}
		for _, o := range rt.state.Orders {
			if o.Kind == "renewal" && o.PanelClientID == clientID &&
				(o.Status == "pending" || o.Status == "provisioning" || o.Status == "awaiting_payment") {
				return nil, "", "", &checkoutError{"duplicate"}
			}
		}
	}
	// Pending limit (counting awaiting_payment) + expiry sweep,
	// then the one quote display and charge share: coupon, then
	// campaign + first-buy on the remainder. Quoting after the
	// sweep means an expired order's first-buy slot is reusable.
	if err := rt.checkPendingLimit(u.ID); err != nil {
		return nil, "", "", err
	}
	quote, reason := rt.quotePlan(u.ID, plan.Price, couponCode)
	if reason != "" {
		return nil, "", "", &checkoutError{"coupon:" + reason}
	}
	if couponCode != "" {
		couponCode = normalizeCouponCode(couponCode)
	}
	due := quote.Due
	if payMethod == "free" && due > 0 {
		// "free" is internal-only (a fully discounted order); a
		// buyer-supplied free method must never settle a paid plan.
		return nil, "", "", &checkoutError{"plan_unavailable"}
	}
	if due == 0 {
		payMethod = "free"
	}
	if isSplitPayMethod(payMethod) {
		if !rt.walletEnabled() {
			return nil, "", "", &checkoutError{"wallet_low"}
		}
		if splitWalletShare(u.WalletBalance, due) >= due {
			// Nothing external left to collect: plain wallet payment.
			payMethod = "wallet"
		}
	}
	switch payMethod {
	case "free":
		order := rt.newShopOrder(u, kind, plan, clientID, couponCode, quote, "free")
		order.Paid, order.PaidAt = true, rt.now
		rt.saveState()
		if err := rt.settlePaidOrder(order); err != nil {
			return order, "", "", err
		}
		return order, "", "", nil
	case "wallet":
		if !rt.walletEnabled() || u.WalletBalance < due {
			return nil, "", "", &checkoutError{"wallet_low"}
		}
		order := rt.newShopOrder(u, kind, plan, clientID, couponCode, quote, "wallet")
		if _, ok := rt.walletMove(u.ID, -due, "purchase", order.ID); !ok {
			delete(rt.state.Orders, order.ID)
			rt.releaseCouponUse(order)
			return nil, "", "", &checkoutError{"wallet_low"}
		}
		order.WalletUsed = due
		order.Paid, order.PaidAt = true, rt.now
		rt.saveState()
		if err := rt.settlePaidOrder(order); err != nil {
			return order, "", "", err
		}
		return order, "", "", nil
	case "online", "wallet_online":
		order := rt.newShopOrder(u, kind, plan, clientID, couponCode, quote, payMethod)
		if payMethod == "wallet_online" && !rt.debitWalletShare(u, order, due) {
			rt.releaseCouponUse(order)
			delete(rt.state.Orders, order.ID)
			return nil, "", "", &checkoutError{"wallet_low"}
		}
		rt.saveState()
		payURL, note, err := rt.startOnlinePayment(order, gatewayID)
		if err != nil {
			rt.noteError("gateway %s: %v", gatewayID, err)
			// The gateway never took the external share: return the
			// debited wallet share exactly once, drop the shell
			// order and free the code.
			rt.discardOrderAfterFailedStart(order)
			rt.saveState()
			return nil, "", "", err
		}
		return order, payURL, note, nil
	case "card", "wallet_card":
		if !sbValidCard(rt.cfg.CardNumber) {
			return nil, "", "", &checkoutError{"card_missing"}
		}
		if strings.TrimSpace(receiptText) == "" {
			return nil, "", "", &checkoutError{"receipt_required"}
		}
		order := rt.newShopOrder(u, kind, plan, clientID, couponCode, quote, payMethod)
		if payMethod == "wallet_card" && !rt.debitWalletShare(u, order, due) {
			rt.releaseCouponUse(order)
			delete(rt.state.Orders, order.ID)
			return nil, "", "", &checkoutError{"wallet_low"}
		}
		order.Status = "pending"
		order.ReceiptText = sbTruncateRunes(strings.TrimSpace(receiptText), 500)
		if err := rt.saveState(); err != nil {
			rt.discardOrderAfterFailedStart(order)
			rt.noteError("plan receipt save failed: %v", err)
			return nil, "", "", &checkoutError{"receipt_save_failed"}
		}
		note := ""
		if !rt.notifyAdminOrder(order) {
			note = receiptNotifyWarning("fa")
		}
		return order, "", note, nil
	}
	return nil, "", "", &checkoutError{"plan_unavailable"}
}

// createTopupOrder charges the wallet by card receipt (admin
// approval) or online payment (verified callback). Split payment
// is refused: a top-up cannot be paid partly from the balance it
// is charging.
// receiptFile optionally carries (fileID, kind) of a photo/document
// receipt. It is attached to the order BEFORE the order is saved
// and the admin is notified — attaching it afterwards (the old bot
// flow) sent the admin a card with no receipt and, in review mode
// "none", auto-approved before the fish was on the order.
func (rt *salesBotRuntime) createTopupOrder(u *salesBotUser, amount int64,
	payMethod, gatewayID, receiptText string, receiptFile ...string) (*salesBotOrder, string, string, error) {
	if rt.state.loadErr != nil {
		return nil, "", "", &checkoutError{"plan_unavailable"}
	}
	if err := rt.checkJoinGateOrder(u.ID); err != nil {
		return nil, "", "", err
	}
	if isSplitPayMethod(payMethod) || payMethod == "wallet" || payMethod == "free" {
		return nil, "", "", &checkoutError{"amount_invalid"}
	}
	if !rt.walletEnabled() {
		return nil, "", "", &checkoutError{"wallet_low"}
	}
	// Round 14: the custom shop limits bind EVERY entry point
	// (mini-app, preset buttons, card, online) through here —
	// the fixed defaults let all of them bypass MinCharge/
	// MaxCharge.
	if lo, hi := rt.topupLimits(); amount < lo || amount > hi {
		return nil, "", "", &checkoutError{"amount_invalid"}
	}
	if err := rt.checkPendingLimit(u.ID); err != nil {
		return nil, "", "", err
	}
	plan := service.SalesPlan{Price: amount}
	switch payMethod {
	case "online":
		order := rt.newShopOrder(u, "topup", plan, "", "", planQuote{ListPrice: amount, Due: amount}, "online")
		rt.saveState()
		payURL, note, err := rt.startOnlinePayment(order, gatewayID)
		if err != nil {
			rt.noteError("gateway %s: %v", gatewayID, err)
			delete(rt.state.Orders, order.ID)
			rt.saveState()
			return nil, "", "", err
		}
		return order, payURL, note, nil
	case "card":
		if !sbValidCard(rt.cfg.CardNumber) {
			return nil, "", "", &checkoutError{"card_missing"}
		}
		if strings.TrimSpace(receiptText) == "" {
			return nil, "", "", &checkoutError{"receipt_required"}
		}
		order := rt.newShopOrder(u, "topup", plan, "", "", planQuote{ListPrice: amount, Due: amount}, "card")
		order.Status = "pending"
		order.ReceiptText = sbTruncateRunes(strings.TrimSpace(receiptText), 500)
		if len(receiptFile) > 0 {
			order.ReceiptFileID = receiptFile[0]
		}
		if len(receiptFile) > 1 {
			order.ReceiptKind = receiptFile[1]
		}
		if err := rt.saveState(); err != nil {
			delete(rt.state.Orders, order.ID)
			rt.noteError("topup receipt save failed: %v", err)
			return nil, "", "", &checkoutError{"receipt_save_failed"}
		}
		note := ""
		if !rt.notifyAdminOrder(order) {
			note = receiptNotifyWarning("fa")
		}
		return order, "", note, nil
	}
	return nil, "", "", &checkoutError{"amount_invalid"}
}

// gatewayTxSame reports whether two recorded tx ids name the same
// transaction on gatewayID. Round 12 prefixes every tx with its
// gateway; a legacy unprefixed record ("123") and its prefixed
// repeat ("zarinpal:123") are the same transaction, while the same
// raw id on a DIFFERENT gateway is not.
func gatewayTxSame(gatewayID, a, b string) bool {
	if a == b {
		return true
	}
	if gatewayID == "" {
		return false
	}
	return a == gatewayID+":"+b || b == gatewayID+":"+a
}

// gatewayTxConflict enforces transaction uniqueness (round 10,
// per-method round 12): one gateway transaction settles exactly
// one order ON THAT GATEWAY. A tx already recorded on a different
// order of the same gateway — or a different tx arriving for an
// order that already recorded one — is refused instead of settling
// a second time; the same raw tx id on another gateway is a
// different transaction and must not block. An empty tx id cannot
// be checked, so it settles nothing.
func (rt *salesBotRuntime) gatewayTxConflict(order *salesBotOrder, txID string) error {
	if txID == "" {
		return fmt.Errorf("gateway tx id missing")
	}
	if order.GatewayTxID != "" &&
		!gatewayTxSame(order.GatewayID, order.GatewayTxID, txID) {
		return fmt.Errorf("gateway tx mismatch for order")
	}
	for _, other := range rt.state.Orders {
		if other == nil || other.ID == order.ID || other.GatewayTxID == "" {
			continue
		}
		// Per-method: only orders paid through the same gateway
		// share a tx namespace. (A legacy order with no recorded
		// gateway still compares, conservatively.)
		if other.GatewayID != "" && order.GatewayID != "" &&
			other.GatewayID != order.GatewayID {
			continue
		}
		if gatewayTxSame(order.GatewayID, other.GatewayTxID, txID) {
			return fmt.Errorf("gateway tx already settled another order")
		}
	}
	return nil
}

// completeOnlineOrder settles a verified online payment exactly
// once; a repeat callback on an approved order is a no-op success,
// and a verified second payment (different tx) on an approved
// order refunds its external share to the buyer's wallet (round 86).
func (rt *salesBotRuntime) completeOnlineOrder(order *salesBotOrder, txID string) error {
	if order.Status == "approved" && (txID == "" || order.GatewayTxID == "" ||
		gatewayTxSame(order.GatewayID, order.GatewayTxID, txID)) {
		return nil
	}
	if order.Status == "approved" {
		if rt.refundDuplicateApprovedPayment(order, txID) == dupRefundPending {
			return fmt.Errorf("duplicate payment refund pending admin review")
		}
		return nil
	}
	if err := rt.gatewayTxConflict(order, txID); err != nil {
		return err
	}
	if orderLatePaymentRefundable(order) {
		// Verified money arrived after the order died (expiry or
		// manual rejection): refund to wallet, never provision.
		return rt.settleLateExpiredPayment(order, txID)
	}
	if order.Status == "provisioning" {
		// A repeat callback for an order stranded mid-provisioning
		// finishes it (round 10) instead of failing forever;
		// provisioning itself is retry-safe.
		if order.GatewayTxID == "" {
			order.GatewayTxID = txID
			rt.saveState()
		}
		return rt.settlePaidOrder(order)
	}
	if order.Status != "awaiting_payment" && order.Status != "pending" {
		return fmt.Errorf("order not awaiting payment")
	}
	if rt.expireAwaitingOrder(order) {
		// Past the TTL but not yet swept: same late-payment path.
		rt.saveState()
		return rt.settleLateExpiredPayment(order, txID)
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
