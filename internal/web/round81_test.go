package web

// Round-81 regressions: pause enforced at order creation,
// plan max_clients/stock_limit/category, order device-cap
// snapshot, stock reservation counting.

import (
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/service"
)

func TestRound81PauseEnforcedAtOrderCreation(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	rt := pocRuntime(ws, now)
	plan := service.SalesPlan{ID: "p1", Name: "P", ProfilePlan: "gaming",
		Days: 30, Price: 50000, Enabled: true}
	buyer := &salesBotUser{ID: 4242, WalletBalance: 1000000}
	rt.state.Users["4242"] = buyer

	rt.shop().PauseDNS = true
	if _, _, _, err := rt.createPlanOrder(buyer, "new", plan, "", "", "wallet", "", ""); err == nil ||
		!strings.Contains(err.Error(), "paused") {
		t.Fatalf("paused DNS order: err=%v, want paused refusal", err)
	}
	rt.shop().PauseDNS = false
	rt.shop().PausePanel = true
	if _, _, _, err := rt.createPanelOrderProductCoupon(buyer, "panel", "", 10000, "wallet", "", "", ""); err == nil ||
		!strings.Contains(err.Error(), "paused") {
		t.Fatalf("paused panel order: err=%v, want paused refusal", err)
	}
}

func TestRound81PlanFieldsValidateAndCaps(t *testing.T) {
	plans, err := service.ValidateSalesPlans([]service.SalesPlan{{
		ID: "p1", Name: "P", ProfilePlan: "gaming", Days: 30,
		Price: 50000, Enabled: true,
		MaxClients: 10, StockLimit: 3, Category: "عمده",
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plans[0].Category != "گیمینگ" {
		t.Fatalf("category = %q, want گیمینگ", plans[0].Category)
	}
	if got := plans[0].EffectiveMaxClients(false); got != 10 {
		t.Fatalf("master cap = %d, want 10", got)
	}
	if got := plans[0].EffectiveMaxClients(true); got != 5 {
		t.Fatalf("reseller cap = %d, want 5", got)
	}
	legacy := service.SalesPlan{}
	if got := legacy.EffectiveMaxClients(false); got != 1 {
		t.Fatalf("legacy cap = %d, want 1", got)
	}
	if _, err := service.ValidateSalesPlans([]service.SalesPlan{{
		ID: "p2", Name: "P", ProfilePlan: "gaming", Days: 30,
		Price: 1, Enabled: true, MaxClients: 99,
	}}, nil); err == nil {
		t.Fatal("max_clients 99 accepted")
	}
}

func TestRound81StockCounting(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	rt := pocRuntime(ws, time.Now().Unix())
	plan := service.SalesPlan{ID: "p1", StockLimit: 2}
	rt.state.Orders["a"] = &salesBotOrder{ID: "a", PlanID: "p1", Status: "awaiting_payment"}
	if rt.planStockExhausted(plan) {
		t.Fatal("1/2 stock read exhausted")
	}
	rt.state.Orders["b"] = &salesBotOrder{ID: "b", PlanID: "p1", Status: "approved"}
	if !rt.planStockExhausted(plan) {
		t.Fatal("2/2 stock not exhausted")
	}
	rt.state.Orders["b"].Status = "rejected"
	if rt.planStockExhausted(plan) {
		t.Fatal("rejected order still reserves stock")
	}
}

func TestRound81OrderSnapshotCap(t *testing.T) {
	order := &salesBotOrder{MaxClients: 10}
	if got := orderEffectiveMaxClients(order, false); got != 10 {
		t.Fatalf("master snapshot = %d, want 10", got)
	}
	if got := orderEffectiveMaxClients(order, true); got != 5 {
		t.Fatalf("reseller snapshot = %d, want 5", got)
	}
	if got := orderEffectiveMaxClients(&salesBotOrder{}, false); got != 1 {
		t.Fatalf("legacy order = %d, want 1", got)
	}
}
