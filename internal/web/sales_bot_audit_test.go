package web

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/service"
)

func sbSeedRenewal(t *testing.T, ws *WebServer) (string, int64) {
	t.Helper()
	client, err := ws.clients.ProvisionClient(service.CreateClientRequest{Name: "Seed", Days: 5, TrafficLimitGB: 1, ProfilePlan: "gaming"})
	if err != nil {
		t.Fatal(err)
	}
	client.TrafficUsedBytes = 2 << 30
	if err := ws.db.SaveClient(*client); err != nil {
		t.Fatal(err)
	}
	st := ws.loadSalesBotState()
	rt := ws.newSalesBotRuntime(context.Background(), ws.loadSalesBot())
	st.Users["222"] = &salesBotUser{ID: 222, Lang: "en", RulesAcceptedAt: 1, RulesVersion: rt.rulesVersion()}
	st.Subscriptions[client.ID] = &salesBotSubscription{TelegramUserID: 222, PanelClientID: client.ID, Profile: "combined", ExpiresAt: client.ExpiresAt.Unix(), CreatedAt: time.Now().Unix()}
	ws.saveSalesBotState(st)
	return client.ID, client.ExpiresAt.Unix()
}

func TestSalesBotRenewalRequiresReceiptBeforeAdmin(t *testing.T) {
	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	secret := ws.loadSalesBot().WebhookSecret
	clientID, expiry := sbSeedRenewal(t, ws)
	fake.reset()
	sbWebhook(t, ws, secret, sbCbUpdate(1, 222, "buyer", "renewsub:"+clientID))
	sbWebhook(t, ws, secret, sbCbUpdate(2, 222, "buyer", "rprofile:gaming"))
	sbWebhook(t, ws, secret, sbCbUpdate(3, 222, "buyer", "renewplan:gaming-30"))
	// Summary buttons must have real text in both languages.
	for _, lang := range []string{"fa", "en"} {
		if sbTr(lang, "confirm_order") == "" || sbTr(lang, "edit") == "" {
			t.Fatalf("empty summary button text for %s", lang)
		}
	}
	pay := fake.lastCallbackDataIn(222, "pay:")
	if pay == "" {
		t.Fatal("pay button missing")
	}
	// Old/foreign nonce cannot open payment or create an admin request.
	sbWebhook(t, ws, secret, sbCbUpdate(4, 222, "buyer", "pay:deadbeef"))
	if len(fake.sentTo(111)) != 0 || len(ws.loadSalesBotState().Orders) != 0 {
		t.Fatal("foreign pay callback created an order/admin message")
	}
	// Correct pay shows the card, still no order/admin message/expiry change.
	sbWebhook(t, ws, secret, sbCbUpdate(5, 222, "buyer", pay))
	if !strings.Contains(fake.lastTextTo(222), "6037-0000-0000-0000") {
		t.Fatalf("card not shown: %q", fake.lastTextTo(222))
	}
	if len(fake.sentTo(111)) != 0 || len(ws.loadSalesBotState().Orders) != 0 {
		t.Fatal("renewal reached admin before receipt")
	}
	if c, _ := ws.clients.GetClient(clientID); c.ExpiresAt.Unix() != expiry {
		t.Fatal("expiry changed before receipt/approval")
	}
	// Receipt creates exactly one pending order and admin notice; expiry
	// still unchanged until approval. Round 80: usage is preserved
	// on approval and the plan volume adds to the remaining volume.
	sbWebhook(t, ws, secret, sbMsgUpdate(6, 222, "buyer", "receipt-1"))
	if len(ws.loadSalesBotState().Orders) != 1 || fake.lastCallbackDataIn(111, "order:approve:") == "" {
		t.Fatal("receipt did not create pending renewal/admin notice")
	}
	if c, _ := ws.clients.GetClient(clientID); c.ExpiresAt.Unix() != expiry {
		t.Fatal("expiry changed before admin approval")
	}
	approve := fake.lastCallbackDataIn(111, "order:approve:")
	// Unknown action and reject-after-provisioning guards are covered by
	// status checks; unknown action must not approve.
	orderID := strings.TrimPrefix(approve, "order:approve:")
	sbWebhook(t, ws, secret, sbCbUpdate(7, 111, "admin", "order:whatever:"+orderID))
	if c, _ := ws.clients.GetClient(clientID); c.ExpiresAt.Unix() != expiry {
		t.Fatal("unknown order action approved renewal")
	}
	sbWebhook(t, ws, secret, sbCbUpdate(8, 111, "admin", approve))
	c, _ := ws.clients.GetClient(clientID)
	if c.ExpiresAt.Unix() <= expiry {
		t.Fatal("approved renewal did not extend")
	}
	// Seeded 1 GB limit / 2 GB used, plan adds 50 GB:
	// quota = 2 used + 0 remaining + 50 = 52, usage untouched.
	if c.TrafficUsedBytes != 2<<30 || c.TrafficLimitGB != 52 {
		t.Fatalf("renewal volume = %v GB limit / %d B used, want 52 GB / %d B",
			c.TrafficLimitGB, c.TrafficUsedBytes, 2<<30)
	}
}

func TestSalesBotAuditGuards(t *testing.T) {
	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	secret := ws.loadSalesBot().WebhookSecret
	clientID, _ := sbSeedRenewal(t, ws)

	// Missing card: payment screen must not enter awaiting_receipt.
	bot := ws.loadSalesBot()
	bot.CardNumber = ""
	ws.saveSalesBot(bot)
	fake.reset()
	sbWebhook(t, ws, secret, sbCbUpdate(1, 222, "buyer", "renewsub:"+clientID))
	sbWebhook(t, ws, secret, sbCbUpdate(2, 222, "buyer", "rprofile:gaming"))
	sbWebhook(t, ws, secret, sbCbUpdate(3, 222, "buyer", "renewplan:gaming-30"))
	sbWebhook(t, ws, secret, sbCbUpdate(4, 222, "buyer", fake.lastCallbackDataIn(222, "pay:")))
	sbWebhook(t, ws, secret, sbMsgUpdate(5, 222, "buyer", "any text"))
	if len(ws.loadSalesBotState().Orders) != 0 || len(fake.sentTo(111)) != 0 {
		t.Fatal("missing card still created order/admin message")
	}

	// Group chats never receive subscription links or flows.
	group := fmt.Sprintf(`{"update_id":6,"message":{"message_id":6,"from":{"id":222,"username":"buyer"},"chat":{"id":-100,"type":"supergroup"},"text":"/mysubs"}}`)
	sbWebhook(t, ws, secret, group)
	if strings.Contains(fake.allTextsTo(-100), "/sub/") {
		t.Fatal("subscription link leaked to group")
	}

	// Expired receipt session: a later message is not a receipt.
	bot = ws.loadSalesBot()
	bot.CardNumber = "6037-0000-0000-0000"
	ws.saveSalesBot(bot)
	st := ws.loadSalesBotState()
	u := st.Users["222"]
	u.SessionState = "awaiting_receipt"
	u.Session = salesBotSession{Kind: "renewal", PlanID: "gaming-30", PanelClientID: clientID, Nonce: "old", ExpiresAt: time.Now().Unix() - 1}
	ws.saveSalesBotState(st)
	fake.reset()
	sbWebhook(t, ws, secret, sbMsgUpdate(7, 222, "buyer", "late receipt"))
	if len(ws.loadSalesBotState().Orders) != 0 || len(fake.sentTo(111)) != 0 {
		t.Fatal("expired session accepted a receipt")
	}

	// Zero-price enabled plans are invalid at validation time.
	if _, err := service.ValidateSalesPlans([]service.SalesPlan{{ID: "x", Name: "X", ProfilePlan: "gaming", Days: 30, Price: 0, Enabled: true}}, nil); err == nil {
		t.Fatal("zero-price enabled plan accepted")
	}
}

// An order stuck in "provisioning" (crash after the claim, before the
// approval finished) can be completed by tapping approve again, and
// cannot be rejected into an orphaned paid account.
func TestSalesBotProvisioningOrderRetry(t *testing.T) {
	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	secret := ws.loadSalesBot().WebhookSecret
	st := ws.loadSalesBotState()
	rt := ws.newSalesBotRuntime(context.Background(), ws.loadSalesBot())
	st.Users["222"] = &salesBotUser{ID: 222, Lang: "en", RulesAcceptedAt: 1, RulesVersion: rt.rulesVersion()}
	st.Orders["ord1"] = &salesBotOrder{
		ID: "ord1", Kind: "new", TelegramUserID: 222, PlanID: "gaming-30",
		Profile: "combined", Price: 150000, Days: 30, QuotaGB: 50,
		ReceiptText: "r", Status: "provisioning", CreatedAt: time.Now().Unix(),
	}
	ws.saveSalesBotState(st)
	fake.reset()
	// Reject is refused while provisioning.
	sbWebhook(t, ws, secret, sbCbUpdate(1, 111, "admin", "order:reject:ord1"))
	if got := ws.loadSalesBotState().Orders["ord1"].Status; got != "provisioning" {
		t.Fatalf("reject during provisioning changed status to %q", got)
	}
	// Approve retries and completes exactly once.
	sbWebhook(t, ws, secret, sbCbUpdate(2, 111, "admin", "order:approve:ord1"))
	order := ws.loadSalesBotState().Orders["ord1"]
	if order.Status != "approved" || order.PanelClientID == "" {
		t.Fatalf("retry approve = %+v, want approved with client", order)
	}
	clients, _ := ws.clients.ListClients()
	if len(clients) != 1 {
		t.Fatalf("clients = %d, want exactly 1", len(clients))
	}
	// The legacy combined order provisions a gaming subscriber.
	if clients[0].ProfilePlan != "gaming" {
		t.Errorf("provisioned profile = %q, want gaming", clients[0].ProfilePlan)
	}
	sbWebhook(t, ws, secret, sbCbUpdate(3, 111, "admin", "order:approve:ord1"))
	if clients, _ := ws.clients.ListClients(); len(clients) != 1 {
		t.Fatalf("double approve created %d clients", len(clients))
	}
}

// Plan validation rejects ids that break Telegram callback_data and
// quota cycles that would fail provisioning after payment.
func TestSalesPlanValidationShapes(t *testing.T) {
	base := service.SalesPlan{ID: "ok-1", Name: "X", ProfilePlan: "gaming", Days: 30, Price: 100, Enabled: true}
	for _, mutate := range []func(*service.SalesPlan){
		func(p *service.SalesPlan) { p.ID = "bad id:with:colons" },
		func(p *service.SalesPlan) { p.ID = strings.Repeat("a", 41) },
		func(p *service.SalesPlan) { p.TrafficReset = "yearly" },
	} {
		p := base
		mutate(&p)
		if _, err := service.ValidateSalesPlans([]service.SalesPlan{p}, nil); err == nil {
			t.Errorf("invalid plan accepted: %+v", p)
		}
	}
	p := base
	p.TrafficReset = " Monthly "
	out, err := service.ValidateSalesPlans([]service.SalesPlan{p}, nil)
	if err != nil || out[0].TrafficReset != "monthly" {
		t.Errorf("monthly cycle = %+v, %v", out, err)
	}
}
