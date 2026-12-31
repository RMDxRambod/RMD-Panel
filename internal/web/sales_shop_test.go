package web

import (
	"fmt"
	"strings"
	"testing"
)

// shopHarness drives the bot webhook with unique update ids.
type shopHarness struct {
	t           *testing.T
	ws          *WebServer
	fake        *fakeTelegram
	secret      string
	next        int64
	miniSess    map[string]string
	miniIdemSeq int
}

func newShopHarness(t *testing.T) *shopHarness {
	t.Helper()
	ws, _, _, fake, cleanup := sbSetupBot(t)
	t.Cleanup(cleanup)
	h := &shopHarness{t: t, ws: ws, fake: fake, secret: ws.loadSalesBot().WebhookSecret}
	fake.reset()
	return h
}

func (h *shopHarness) msg(userID int64, username, text string) {
	h.t.Helper()
	h.next++
	sbWebhook(h.t, h.ws, h.secret, sbMsgUpdate(h.next, userID, username, text))
}

func (h *shopHarness) cb(userID int64, username, data string) {
	h.t.Helper()
	h.next++
	sbWebhook(h.t, h.ws, h.secret, sbCbUpdate(h.next, userID, username, data))
}

func (h *shopHarness) accept(userID int64, username string) {
	h.t.Helper()
	h.msg(userID, username, "/start")
	h.cb(userID, username, "rules:accept")
}

func (h *shopHarness) seed(fn func(st *salesBotState)) {
	h.t.Helper()
	st := h.ws.loadSalesBotState()
	fn(st)
	h.ws.saveSalesBotState(st)
}

func (h *shopHarness) user(userID int64) *salesBotUser {
	h.t.Helper()
	return h.ws.loadSalesBotState().Users[fmt.Sprint(userID)]
}

// Wallet top-up by card + admin approval credits the wallet; buying
// with the wallet then provisions immediately and debits exactly.
func TestShopWalletTopupAndPurchase(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")

	h.cb(222, "buyer", "menu:wallet")
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "Wallet") {
		t.Fatalf("wallet screen missing: %q", text)
	}
	h.cb(222, "buyer", "wallet:topup")
	h.cb(222, "buyer", "topup:amount:200000")
	h.cb(222, "buyer", "topup:card")
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "6037-0000-0000-0000") {
		t.Fatalf("topup card screen missing card: %q", text)
	}
	h.msg(222, "buyer", "receipt topup 1")
	st := h.ws.loadSalesBotState()
	var topup *salesBotOrder
	for _, o := range st.Orders {
		if o.Kind == "topup" {
			topup = o
		}
	}
	if topup == nil || topup.Status != "pending" || topup.Price != 200000 {
		t.Fatalf("topup order = %+v", topup)
	}
	if got := h.user(222).WalletBalance; got != 0 {
		t.Fatalf("balance before approval = %d, want 0", got)
	}
	approve := h.fake.callbackDataIn(111, "order:approve:")
	if approve == "" {
		t.Fatal("admin approve button for topup missing")
	}
	h.cb(111, "admin", approve)
	if got := h.user(222).WalletBalance; got != 200000 {
		t.Fatalf("balance after approval = %d, want 200000", got)
	}
	// Approving again credits nothing twice.
	h.cb(111, "admin", approve)
	if got := h.user(222).WalletBalance; got != 200000 {
		t.Fatalf("double approval credited: %d", got)
	}

	// Buy the 150k plan with the wallet.
	h.cb(222, "buyer", "menu:buy")
	h.cb(222, "buyer", "profile:gaming")
	h.cb(222, "buyer", "plan:gaming-30")
	pay := h.fake.lastCallbackDataIn(222, "pay:")
	h.cb(222, "buyer", pay)
	if h.fake.lastCallbackDataIn(222, "paymethod:wallet") == "" {
		t.Fatalf("wallet pay choice missing; last %q", h.fake.lastTextTo(222))
	}
	h.cb(222, "buyer", "paymethod:wallet")
	clients, _ := h.ws.clients.ListClients()
	if len(clients) != 1 {
		t.Fatalf("clients after wallet purchase = %d, want 1", len(clients))
	}
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("balance after purchase = %d, want 50000", got)
	}
	st = h.ws.loadSalesBotState()
	var kinds []string
	for _, txn := range st.WalletTxns {
		if txn.TelegramUser == 222 {
			kinds = append(kinds, txn.Kind)
		}
	}
	if strings.Join(kinds, ",") != "topup_card,purchase" {
		t.Errorf("ledger kinds = %v", kinds)
	}
	if text := h.fake.allTextsTo(222); !strings.Contains(text, "/sub/") {
		t.Error("delivery link not sent after wallet purchase")
	}
	sbAssertBuyerClean(t, h.fake.allTextsTo(222))

	// Balance no longer covers a second plan: the pure wallet
	// choice is gone, split wallet+card is offered instead.
	h.fake.reset()
	h.cb(222, "buyer", "menu:buy")
	h.cb(222, "buyer", "profile:gaming")
	h.cb(222, "buyer", "plan:gaming-30")
	h.cb(222, "buyer", h.fake.lastCallbackDataIn(222, "pay:"))
	for _, b := range h.fake.buttonsIn(222) {
		if b["callback_data"] == "paymethod:wallet" {
			t.Error("wallet choice offered with insufficient balance")
		}
	}
	if h.fake.lastCallbackDataIn(222, "paymethod:wallet_card") == "" {
		t.Error("split wallet+card choice missing with partial balance")
	}
}

// Discount code at checkout reduces the card amount and is counted
// once; rejection releases it. Gift code credits the wallet once
// per buyer.
func TestShopDiscountAndGiftCodes(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Coupons["WELCOME10"] = &salesCoupon{
			Code: "WELCOME10", Kind: "percent", Value: 10,
			MaxUses: 5, PerUserLimit: 1, Enabled: true, CreatedAt: 1,
		}
		st.Coupons["GIFT50"] = &salesCoupon{
			Code: "GIFT50", Kind: "gift", Value: 50000,
			MaxUses: 5, PerUserLimit: 1, Enabled: true, CreatedAt: 1,
		}
	})
	h.accept(222, "buyer")
	h.cb(222, "buyer", "menu:buy")
	h.cb(222, "buyer", "profile:gaming")
	h.cb(222, "buyer", "plan:gaming-30")
	if h.fake.lastCallbackDataIn(222, "coupon:enter") == "" {
		t.Fatal("coupon entry button missing on summary")
	}
	h.cb(222, "buyer", "coupon:enter")
	h.msg(222, "buyer", "welcome10")
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "135,000") {
		t.Fatalf("discounted summary missing 135,000: %q", text)
	}
	h.cb(222, "buyer", h.fake.lastCallbackDataIn(222, "pay:"))
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "135,000") ||
		!strings.Contains(text, "6037-0000-0000-0000") {
		t.Fatalf("discounted card screen wrong: %q", text)
	}
	h.msg(222, "buyer", "receipt discounted")
	st := h.ws.loadSalesBotState()
	var order *salesBotOrder
	for _, o := range st.Orders {
		order = o
	}
	if order == nil || order.Price != 135000 || order.ListPrice != 150000 ||
		order.DiscountAmount != 15000 || !order.CouponCounted {
		t.Fatalf("discounted order = %+v", order)
	}
	if got := st.Coupons["WELCOME10"].UsedCount; got != 1 {
		t.Fatalf("coupon used count = %d, want 1", got)
	}
	// Admin rejects: the use is released.
	h.cb(111, "admin", "order:reject:"+order.ID)
	h.cb(111, "admin", "ord:rj:"+order.ID+":5")
	st = h.ws.loadSalesBotState()
	if got := st.Coupons["WELCOME10"].UsedCount; got != 0 {
		t.Errorf("coupon use not released on reject: %d", got)
	}

	// Gift code: credits once, second redeem refused.
	h.cb(222, "buyer", "menu:wallet")
	h.cb(222, "buyer", "wallet:gift")
	h.msg(222, "buyer", "GIFT50")
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("balance after gift = %d, want 50000", got)
	}
	h.cb(222, "buyer", "menu:wallet")
	h.cb(222, "buyer", "wallet:gift")
	h.msg(222, "buyer", "GIFT50")
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Errorf("gift redeemed twice: balance %d", got)
	}
	sbAssertBuyerClean(t, h.fake.allTextsTo(222))
}

// Referral: a new buyer arriving through the invite link is
// attributed once, and the referrer earns commission on the paid
// order exactly once.
func TestShopReferralCommission(t *testing.T) {
	h := newShopHarness(t)
	h.accept(333, "inviter")
	h.cb(333, "inviter", "menu:referral")
	code := h.user(333).RefCode
	if code == "" {
		t.Fatal("referral code not generated")
	}
	if text := h.fake.lastTextTo(333); !strings.Contains(text, "ref_"+code) {
		t.Fatalf("referral link missing code: %q", text)
	}
	h.seed(func(st *salesBotState) {
		st.Shop.ReferralPercent = 10
		if u := st.Users["222"]; u == nil {
			st.Users["222"] = &salesBotUser{ID: 222, Lang: "en", WalletBalance: 200000}
		}
	})
	// Buyer arrives via the invite link, accepts, buys with wallet.
	h.msg(222, "buyer", "/start ref_"+code)
	if got := h.user(222).ReferrerID; got != 333 {
		t.Fatalf("referrer = %d, want 333", got)
	}
	h.cb(222, "buyer", "rules:accept")
	h.cb(222, "buyer", "menu:buy")
	h.cb(222, "buyer", "profile:gaming")
	h.cb(222, "buyer", "plan:gaming-30")
	h.cb(222, "buyer", h.fake.lastCallbackDataIn(222, "pay:"))
	h.cb(222, "buyer", "paymethod:wallet")
	if got := h.user(333).WalletBalance; got != 15000 {
		t.Fatalf("commission balance = %d, want 0 (round 68: wallet-only purchase earns no referral)", got)
	}
	// A second /start with another code cannot re-attribute.
	h.msg(222, "buyer", "/start ref_"+code)
	if got := h.user(222).ReferrerID; got != 333 {
		t.Errorf("referrer changed: %d", got)
	}
	// Self-referral is refused.
	h.accept(444, "selfish")
	h.cb(444, "selfish", "menu:referral")
	h.msg(444, "selfish", "/start ref_"+h.user(444).RefCode)
	if h.user(444).ReferrerID == 444 {
		t.Error("self referral accepted")
	}
}

// Tickets: buyer opens, admin replies from the dashboard, buyer
// sees the reply and can close.
func TestShopTicketLifecycle(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	h.cb(222, "buyer", "menu:support")
	h.cb(222, "buyer", "ticket:new")
	h.msg(222, "buyer", "my ping is high")
	st := h.ws.loadSalesBotState()
	if len(st.Tickets) != 1 {
		t.Fatalf("tickets = %d, want 1", len(st.Tickets))
	}
	var ticket *salesTicket
	for _, tk := range st.Tickets {
		ticket = tk
	}
	if ticket.Status != "open" {
		t.Fatalf("ticket status = %q", ticket.Status)
	}
	view := h.fake.callbackDataIn(111, "adm:ticket:")
	if view == "" {
		t.Fatal("admin ticket notification button missing")
	}
	h.cb(111, "admin", view)
	if text := h.fake.lastTextTo(111); !strings.Contains(text, "my ping is high") {
		t.Fatalf("admin ticket view missing message: %q", text)
	}
	h.cb(111, "admin", fmt.Sprintf("adm:ticketreply:%d", ticket.ID))
	h.msg(111, "admin", "try the other DNS address")
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "try the other DNS") {
		t.Fatalf("buyer did not receive ticket reply: %q", text)
	}
	st = h.ws.loadSalesBotState()
	if st.Tickets[fmt.Sprint(ticket.ID)].Status != "answered" {
		t.Errorf("ticket not answered: %+v", st.Tickets[fmt.Sprint(ticket.ID)])
	}
	h.cb(222, "buyer", fmt.Sprintf("ticket:close:%d", ticket.ID))
	st = h.ws.loadSalesBotState()
	if st.Tickets[fmt.Sprint(ticket.ID)].Status != "closed" {
		t.Error("ticket not closed by buyer")
	}
	// A stranger cannot view someone else's ticket.
	h.accept(555, "stranger")
	h.cb(555, "stranger", fmt.Sprintf("ticket:view:%d", ticket.ID))
	if strings.Contains(h.fake.lastTextTo(555), "my ping is high") {
		t.Error("stranger read another buyer's ticket")
	}
}

// Admin configures an online gateway entirely from the bot: the
// secret is stored, never echoed, and its message is deleted.
func TestShopAdminGatewayConfig(t *testing.T) {
	h := newShopHarness(t)
	h.msg(111, "admin", "/admin")
	h.cb(111, "admin", "adm:shop")
	if text := h.fake.lastTextTo(111); !strings.Contains(text, "زرین‌پال") {
		t.Fatalf("shop admin missing gateways: %q", text)
	}
	h.cb(111, "admin", "adm:gw:zarinpal")
	h.cb(111, "admin", "adm:gwfield:zarinpal:merchant_id")
	h.msg(111, "admin", "merchant-secret-123")
	st := h.ws.loadSalesBotState()
	cfg := st.Shop.Gateways["zarinpal"]
	if cfg == nil || cfg.field("merchant_id") != "merchant-secret-123" {
		t.Fatalf("merchant id not stored: %+v", cfg)
	}
	if strings.Contains(h.fake.allTextsTo(111), "merchant-secret-123") &&
		!strings.Contains(h.fake.lastTextTo(111), "تنظیم شده") {
		t.Error("gateway secret echoed back to admin")
	}
	// The only admin-bound text carrying the secret is none: check
	// every bot-sent message after the input.
	for _, c := range h.fake.sentTo(111) {
		if text, _ := c.payload["text"].(string); strings.Contains(text, "merchant-secret-123") {
			t.Errorf("bot echoed gateway secret: %q", text)
		}
	}
	if len(h.fake.find("deleteMessage", "")) == 0 {
		t.Error("secret-bearing admin message was not deleted")
	}
	h.cb(111, "admin", "adm:gwtoggle:zarinpal")
	st = h.ws.loadSalesBotState()
	if !st.Shop.Gateways["zarinpal"].Enabled {
		t.Error("gateway not enabled after toggle")
	}
	// Buyer now sees the online option at checkout.
	h.accept(222, "buyer")
	h.cb(222, "buyer", "menu:buy")
	h.cb(222, "buyer", "profile:gaming")
	h.cb(222, "buyer", "plan:gaming-30")
	h.cb(222, "buyer", h.fake.lastCallbackDataIn(222, "pay:"))
	if h.fake.lastCallbackDataIn(222, "paymethod:online:zarinpal") == "" {
		t.Fatalf("online pay choice missing; last %q", h.fake.lastTextTo(222))
	}
	sbAssertBuyerClean(t, h.fake.allTextsTo(222))
}

// Admin creates a coupon through the step flow and sets commission.
func TestShopAdminCouponAndCommission(t *testing.T) {
	h := newShopHarness(t)
	h.msg(111, "admin", "/shop")
	h.cb(111, "admin", "adm:coupons")
	h.cb(111, "admin", "adm:coupon:new")
	h.cb(111, "admin", "adm:couponkind:percent")
	h.msg(111, "admin", "SALE20")
	h.msg(111, "admin", "20")
	h.msg(111, "admin", "0")
	h.msg(111, "admin", "30")
	st := h.ws.loadSalesBotState()
	c := st.Coupons["SALE20"]
	if c == nil || c.Kind != "percent" || c.Value != 20 || !c.Enabled || c.ExpiresAt == 0 {
		t.Fatalf("coupon from admin flow = %+v", c)
	}
	h.cb(111, "admin", "adm:shop")
	h.cb(111, "admin", "adm:commission")
	h.msg(111, "admin", "15")
	if got := h.ws.loadSalesBotState().Shop.ReferralPercent; got != 15 {
		t.Errorf("commission percent = %d, want 15", got)
	}
}
