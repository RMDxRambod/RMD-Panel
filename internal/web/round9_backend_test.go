package web

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// Round 9 item 1: web-panel gift codes are never unlimited, and a
// legacy unlimited gift already in the state is bounded at
// redemption (one total, one per user).
func TestRound9PanelGiftCapsAndLegacyRedeem(t *testing.T) {
	h := newShopHarness(t)
	if _, err := panelDo(t, h.ws, "coupon_save", map[string]any{
		"code": "gift1", "kind": "gift", "value": 50000, "enabled": true,
		"max_uses": 0, "per_user_limit": 0,
	}); err != nil {
		t.Fatalf("coupon_save gift: %v", err)
	}
	st := h.ws.loadSalesBotState()
	c := st.Coupons["GIFT1"]
	if c == nil || c.MaxUses != 1 || c.PerUserLimit != 1 {
		t.Fatalf("gift caps = %+v, want max 1 / per-user 1", c)
	}
	// Legacy unlimited gift: first redemption works, second (even
	// by another user) does not.
	h.seed(func(st *salesBotState) {
		st.Coupons["LEGACY"] = &salesCoupon{
			Code: "LEGACY", Kind: "gift", Value: 10000, Enabled: true,
		}
		if st.Users["222"] == nil {
			st.Users["222"] = &salesBotUser{ID: 222}
		}
		if st.Users["333"] == nil {
			st.Users["333"] = &salesBotUser{ID: 333}
		}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	u1 := rt.state.Users["222"]
	if _, reason := rt.redeemGift(u1, "LEGACY"); reason != "" {
		t.Fatalf("first legacy redeem: %q", reason)
	}
	rt2 := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if _, reason := rt2.redeemGift(rt2.state.Users["333"], "LEGACY"); reason != "exhausted" {
		t.Fatalf("second legacy redeem reason = %q, want exhausted", reason)
	}
	if got := h.user(222).WalletBalance; got != 10000 {
		t.Fatalf("wallet = %d, want 10000 (credited once)", got)
	}
}

// Round 9 item 4: 10 failed coupon attempts/hour/user blocks even
// a valid code; gift has its own budget.
func TestRound9CodeGuessingRateLimit(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Coupons["REAL10"] = &salesCoupon{
			Code: "REAL10", Kind: "percent", Value: 10, Enabled: true,
		}
		st.Coupons["GIFTX"] = &salesCoupon{
			Code: "GIFTX", Kind: "gift", Value: 1000, Enabled: true, MaxUses: 5,
		}
		if st.Users["222"] == nil {
			st.Users["222"] = &salesBotUser{ID: 222}
		}
	})
	for i := 0; i < codeAttemptLimit; i++ {
		rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
		if _, reason := rt.couponDiscountFor(fmt.Sprintf("GUESS%d", i), 100000, 222); reason != "not_found" {
			t.Fatalf("guess %d reason = %q", i, reason)
		}
	}
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if _, reason := rt.couponDiscountFor("REAL10", 100000, 222); reason != "rate_limited" {
		t.Fatalf("valid code after limit: reason = %q, want rate_limited", reason)
	}
	// Another user is unaffected, and the gift budget is separate.
	if _, reason := rt.couponDiscountFor("REAL10", 100000, 999); reason != "" {
		t.Fatalf("other user blocked: %q", reason)
	}
	if _, reason := rt.redeemGift(rt.state.Users["222"], "GIFTX"); reason != "" {
		t.Fatalf("gift blocked by coupon budget: %q", reason)
	}
	// Gift guessing is capped too.
	for i := 0; i < codeAttemptLimit; i++ {
		rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
		rt.redeemGift(rt.state.Users["222"], fmt.Sprintf("NOPE%d", i))
	}
	rt = h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if _, reason := rt.redeemGift(rt.state.Users["222"], "GIFTX"); reason != "rate_limited" {
		t.Fatalf("gift after limit: reason = %q, want rate_limited", reason)
	}
}

// Round 9 item 2: reconcile merges only its own fields onto the
// freshest settings; a plan saved after the snapshot survives.
func TestRound9ReconcilePreservesFreshSettings(t *testing.T) {
	h := newShopHarness(t)
	snapshot := h.ws.loadSalesBot()
	fresh := snapshot
	fresh.Plans = append(append([]service.SalesPlan{}, snapshot.Plans...), service.SalesPlan{
		ID: "fresh-plan", Name: "Fresh", ProfilePlan: "gaming",
		Days: 30, TrafficGB: 10, Price: 1000, Enabled: true,
	})
	if err := h.ws.saveSalesBot(fresh); err != nil {
		t.Fatal(err)
	}
	if msg := h.ws.reconcileSalesBot(context.Background(), snapshot.Token, &snapshot, reconcileOnTest); msg != "" {
		t.Fatalf("reconcile: %s", msg)
	}
	stored := h.ws.loadSalesBot()
	found := false
	for _, p := range stored.Plans {
		if p.ID == "fresh-plan" {
			found = true
		}
	}
	if !found {
		t.Fatal("reconcile overwrote fresh settings (fresh-plan lost)")
	}
	if stored.BotStatus != salesBotStatusConnected {
		t.Fatalf("status = %q, want connected", stored.BotStatus)
	}
}

// Round 9 item 3: a gateway action authorised against the old
// owner must not run after ownership changed — no join code.
func TestRound9GatewayActionOwnershipRace(t *testing.T) {
	ws, _, _, cleanup := panelWeb(t)
	defer cleanup()
	gw := database.Gateway{
		ID: "gw-round9", Name: "Node", OwnerResellerID: "reseller-a",
		Enabled: true, ApprovalStatus: database.GatewayAwaitingJoin,
	}
	if err := ws.db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	stale := gw
	gw.OwnerResellerID = "reseller-b"
	if err := ws.db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.gatewayAction(&stale, "join-code", map[string]any{}, time.Now().Unix()); err == nil {
		t.Fatal("join-code issued for the previous owner")
	}
	codes, err := ws.db.ListJoinCodes(gw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 0 {
		t.Fatalf("join codes issued despite ownership change: %d", len(codes))
	}
}

// Round 9 item 7: parallel callbacks cannot exceed the attempt
// cap — attempts are reserved in phase 1 under the lock.
func TestRound9GatewayCallbackParallelCap(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	h.seed(func(st *salesBotState) {
		st.Orders["ord-cap"] = &salesBotOrder{
			ID: "ord-cap", TelegramUserID: 222, Kind: "new",
			Status: "awaiting_payment", GatewayID: "zarinpal",
			GatewayRef: "A0001", Price: 150000, ListPrice: 150000,
			CreatedAt: time.Now().Unix(),
		}
	})
	var verifies atomic.Int64
	release := make(chan struct{})
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		verifies.Add(1)
		<-release // hold verification open so callbacks pile up
		return 200, map[string]any{"data": map[string]any{"message": "NOK"}}, nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 15; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.callback("gw=zarinpal&order=ord-cap&Authority=A0001&Status=OK")
		}()
	}
	// Wait until the cap's worth of verifications are in flight,
	// then let them finish; the rest must never reach verify.
	deadline := time.Now().Add(10 * time.Second)
	for verifies.Load() < 10 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	close(release)
	wg.Wait()
	if got := verifies.Load(); got != 10 {
		t.Fatalf("verify calls = %d, want exactly the cap 10", got)
	}
}

// Round 9 items 6: renewal rechecks ownership and preserves the
// operator's disabled toggle.
func TestRound9RenewalRechecks(t *testing.T) {
	ws, _, _, cleanup := panelWeb(t)
	defer cleanup()
	client, err := ws.clients.ProvisionClient(service.CreateClientRequest{
		Name: "renew-me", Days: 5, TrafficLimitGB: 10, ProfilePlan: "gaming",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	mkRT := func() *salesBotRuntime {
		return &salesBotRuntime{
			ws: ws, ctx: context.Background(), now: now,
			state: &salesBotState{
				Users: map[string]*salesBotUser{}, Orders: map[string]*salesBotOrder{},
				Subscriptions: map[string]*salesBotSubscription{},
				Coupons:       map[string]*salesCoupon{}, Tickets: map[string]*salesTicket{},
			},
		}
	}
	order := &salesBotOrder{
		ID: "ord-renew", Kind: "renewal", PanelClientID: client.ID,
		Days: 30, QuotaGB: 10, Profile: "gaming",
	}
	// Ownership moved to a reseller: master renewal must refuse.
	raw, err := ws.db.GetClientRaw(client.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw.OwnerResellerID = "some-reseller"
	if err := ws.db.SaveClient(*raw); err != nil {
		t.Fatal(err)
	}
	if _, err := mkRT().provisionOrder(order); err == nil {
		t.Fatal("master renewal of reseller-owned client succeeded")
	}
	// Back to master, operator-disabled: renewal extends expiry
	// but does not re-enable.
	raw.OwnerResellerID = ""
	raw.Enabled = false
	if err := ws.db.SaveClient(*raw); err != nil {
		t.Fatal(err)
	}
	before, _ := ws.db.GetClientRaw(client.ID)
	if _, err := mkRT().provisionOrder(order); err != nil {
		t.Fatalf("renewal: %v", err)
	}
	after, _ := ws.db.GetClientRaw(client.ID)
	if after.Enabled {
		t.Fatal("renewal lifted the operator's disable")
	}
	if !after.ExpiresAt.After(before.ExpiresAt) {
		t.Fatal("renewal did not extend expiry")
	}
}

// Round 9 items 8+9+17: idempotency cap, aggregate server
// status, broadcast round-robin rotation.
func TestRound9IdemCapAggregateStatusRotate(t *testing.T) {
	now := time.Now().Unix()
	st := &salesBotState{MiniAppIdem: map[string]miniAppIdemRecord{}}
	for i := 0; i < miniAppIdemCap+500; i++ {
		st.MiniAppIdem[fmt.Sprintf("k%d", i)] = miniAppIdemRecord{At: now - int64(miniAppIdemCap+500-i)}
	}
	pruneSalesBotState(st, now)
	if len(st.MiniAppIdem) != miniAppIdemCap {
		t.Fatalf("idem records = %d, want cap %d", len(st.MiniAppIdem), miniAppIdemCap)
	}
	if _, ok := st.MiniAppIdem["k0"]; ok {
		t.Fatal("oldest idem record kept past the cap")
	}

	ws, _, _, cleanup := panelWeb(t)
	defer cleanup()
	if err := ws.db.SaveGateway(database.Gateway{
		ID: "gw-agg", Name: "SecretNodeName", Enabled: true,
		ApprovalStatus:  database.GatewayApproved,
		LastHeartbeatAt: now, LastReportedStatus: "serving",
	}); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveLogicalNode(database.LogicalNode{
		ID: "node-agg", GatewayID: "gw-agg", TenantID: "tenant-agg", Name: "SecretNodeName", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	queue := &[]telegramSendJob{}
	rt := &salesBotRuntime{ws: ws, state: &salesBotState{}, now: now, sendQueue: queue}
	rt.showServerStatus(222, "fa")
	if len(*queue) != 1 {
		t.Fatalf("queued sends = %d", len(*queue))
	}
	text, _ := (*queue)[0].payload["text"].(string)
	if strings.Contains(text, "SecretNodeName") {
		t.Fatalf("buyer status leaked node name: %q", text)
	}
	if !strings.Contains(text, "سرورها: آنلاین") {
		t.Fatalf("aggregate status missing: %q", text)
	}

	scopes := []string{"", "r1", "r2"}
	if got := rotateScopes(scopes, 1); got[0] != "r1" || got[2] != "" {
		t.Fatalf("rotate(1) = %v", got)
	}
	if got := rotateScopes(scopes, 4); got[0] != "r1" {
		t.Fatalf("rotate(4) = %v", got)
	}
}
