package web

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 11 item 1: deleting a user ends (keeps) the PAYG segment,
// so the unbilled period is still charged.
func TestRound11DeleteUserKeepsEndedSegmentAndDebt(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "payg-del", database.NodeModeOwn, database.BillingPayg, 0)
	if _, _, err := ws.creditResellerWallet(r.ID, 1000, "test", "ord-del", now, ""); err != nil {
		t.Fatal(err)
	}
	r19Node(t, ws, "gw-payg-del", r.ID, "n-payg-del")
	client := database.Client{
		ID: "del-user-1", Name: "u", Token: "tok-del-1", Enabled: true,
		OwnerResellerID: r.ID, NodeID: "n-payg-del", CreatedAt: time.Unix(now-3600, 0),
	}
	if err := ws.db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveResellerUserBilling(database.ResellerUserBilling{
		UserID: client.ID, ResellerID: r.ID, StartedAt: now - 3600,
	}); err != nil {
		t.Fatal(err)
	}
	wallet, _ := ws.db.GetResellerWallet(r.ID)
	wallet.LastBilledAt = now - 3600
	if err := ws.db.SaveResellerWallet(*wallet); err != nil {
		t.Fatal(err)
	}
	if err := ws.deleteAdminClient(client.ID); err != nil {
		t.Fatal(err)
	}
	seg, err := ws.db.GetResellerUserBilling(client.ID)
	if err != nil || seg == nil {
		t.Fatalf("segment after delete = %v, %v; want kept", seg, err)
	}
	if seg.EndedAt == 0 {
		t.Fatal("segment not ended after delete")
	}
	billed, err := ws.billResellerWallet(r.ID, seg.EndedAt+10)
	if err != nil {
		t.Fatal(err)
	}
	// Fixed 70/h + user 70/h for the hour before deletion: the
	// charge must exceed the fixed fee alone (~70 Toman).
	charged := 1000*paygMicro - billed.BalanceMicro
	if charged <= 130*paygMicro {
		t.Fatalf("charged %d micro, want fixed+user hour (>130 Toman)", charged)
	}
}

// Round 11 item 2: no per-user fee on a disabled node/gateway or
// an unapproved gateway (host parity).
func TestRound11PaygNodeGatewayGate(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "payg-gate", database.NodeModeOwn, database.BillingPayg, 0)
	gw := database.Gateway{
		ID: "gw-gate", Name: "g", OwnerResellerID: r.ID, Enabled: true,
		ApprovalStatus: database.GatewayApproved, CreatedAt: now, UpdatedAt: now,
	}
	if err := ws.db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	node := database.LogicalNode{
		ID: "node-gate", GatewayID: gw.ID, TenantID: "t1", Name: "n",
		Enabled: true, Plan: "gaming", CreatedAt: now, UpdatedAt: now,
	}
	if err := ws.db.SaveLogicalNode(node); err != nil {
		t.Fatal(err)
	}
	client := database.Client{
		ID: "gate-user", Name: "u", Token: "tok-gate", Enabled: true,
		OwnerResellerID: r.ID, NodeID: node.ID, CreatedAt: time.Unix(now-3600, 0),
	}
	if err := ws.db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveResellerUserBilling(database.ResellerUserBilling{
		UserID: client.ID, ResellerID: r.ID, StartedAt: now - 3600,
	}); err != nil {
		t.Fatal(err)
	}
	segments := func() int {
		segs, err := ws.activeUserSegments(r.ID, now-3600, now)
		if err != nil {
			t.Fatal(err)
		}
		return len(segs)
	}
	if got := segments(); got != 1 {
		t.Fatalf("approved+enabled segments = %d, want 1", got)
	}
	gw.ApprovalStatus = database.GatewayPendingApproval
	if err := ws.db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	if got := segments(); got != 0 {
		t.Fatalf("unapproved gateway segments = %d, want 0", got)
	}
	gw.ApprovalStatus = database.GatewayApproved
	gw.Enabled = false
	if err := ws.db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	if got := segments(); got != 0 {
		t.Fatalf("disabled gateway segments = %d, want 0", got)
	}
	gw.Enabled = true
	if err := ws.db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	node.Enabled = false
	if err := ws.db.SaveLogicalNode(node); err != nil {
		t.Fatal(err)
	}
	if got := segments(); got != 0 {
		t.Fatalf("disabled node segments = %d, want 0", got)
	}
}

// Round 11 item 3: CubePay unsigned payment_id cannot poison the
// tx id, and a missing stored authority never verifies.
func TestRound11CubepayTxFromStoredAuthority(t *testing.T) {
	def, cfg := gwTestCfg("cubepay", map[string]string{"api_key": "key1"})
	sig := gwHMACHex(sha256.New, "key1", []byte("ord1|paid|150000"))
	params := map[string]any{
		"authority": "crypto1", "order_id": "ord1", "status": "paid",
		"amount": "150000", "sig": sig, "payment_id": "victim-tx",
	}
	ok, tx := gwTestVerify(def, cfg, "auth1", params, nil, nil, "")
	if !ok || tx != "cubepay:auth1" {
		t.Fatalf("cubepay crypto verify = %v %q, want cubepay:auth1", ok, tx)
	}
	// No stored authority: callback-supplied authority proves nothing.
	if ok, _ := gwTestVerify(def, cfg, "", params, nil, nil, ""); ok {
		t.Fatal("cubepay verified without stored authority")
	}
}

// Round 11 item 4: SubDomain uniqueness, master-domain rejection,
// format, and the legacy-duplicate read guard.
func TestRound11ResellerSubDomainValidation(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.mydns.ir"
	a := mtCreateReseller(t, ws, "sub-a", database.NodeModeOwn, database.BillingLegacy, 0)
	b := mtCreateReseller(t, ws, "sub-b", database.NodeModeOwn, database.BillingLegacy, 0)
	a.SubDomain = "shop.mydns.ir"
	if err := ws.db.SaveReseller(*a); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.validateResellerSubDomain(b.ID, "SHOP.mydns.ir."); err == nil {
		t.Fatal("duplicate SubDomain accepted")
	}
	if _, err := ws.validateResellerSubDomain(b.ID, "panel.mydns.ir"); err == nil {
		t.Fatal("master domain accepted as SubDomain")
	}
	for _, bad := range []string{"https://x.mydns.ir", "x.mydns.ir:8443", "x_mydns.ir", "localhost", "127.0.0.1", "-x.mydns.ir"} {
		if _, err := ws.validateResellerSubDomain(b.ID, bad); err == nil {
			t.Fatalf("invalid SubDomain %q accepted", bad)
		}
	}
	host, err := ws.validateResellerSubDomain(b.ID, "B-Shop.MyDNS.ir.")
	if err != nil || host != "b-shop.mydns.ir" {
		t.Fatalf("valid SubDomain = %q, %v", host, err)
	}
	// Legacy duplicate rows read as unset for both owners.
	b.SubDomain = "shop.mydns.ir"
	if err := ws.db.SaveReseller(*b); err != nil {
		t.Fatal(err)
	}
	client := &database.Client{ID: "c1", OwnerResellerID: a.ID}
	if got := ws.resellerSubDomain(client); got != "" {
		t.Fatalf("legacy duplicate SubDomain read as %q, want unset", got)
	}
}

// Round 11 item 5a: public-route rate limit budgets by kind/IP.
func TestRound11SalesPublicRateLimit(t *testing.T) {
	ip := fmt.Sprintf("203.0.113.%d", time.Now().Unix()%200+1)
	now := time.Now().Unix()
	limit := salesPublicRateLimit("miniapp-api")
	for i := 0; i < limit; i++ {
		if !salesPublicRateAllow("miniapp-api", ip, now) {
			t.Fatalf("request %d inside budget refused", i)
		}
	}
	if salesPublicRateAllow("miniapp-api", ip, now) {
		t.Fatal("over-budget request allowed")
	}
	// Another kind and the next window have their own budget.
	if !salesPublicRateAllow("callback", ip, now) {
		t.Fatal("callback budget polluted by miniapp-api")
	}
	if !salesPublicRateAllow("miniapp-api", ip, now+61) {
		t.Fatal("next window still blocked")
	}
}

// Round 11 item 5b: callback order resolution (composite ref,
// newest wins) and the no-reference early reject predicate.
func TestRound11GatewayCallbackResolve(t *testing.T) {
	now := time.Now().Unix()
	rt := &salesBotRuntime{state: &salesBotState{Orders: map[string]*salesBotOrder{
		"old": {ID: "old", GatewayID: "cubepay", GatewayRef: "ref1:extra", CreatedAt: now - 100},
		"new": {ID: "new", GatewayID: "cubepay", GatewayRef: "ref1:other", CreatedAt: now},
		"oth": {ID: "oth", GatewayID: "zarinpal", GatewayRef: "ref1", CreatedAt: now + 100},
	}}}
	got := resolveGatewayCallbackOrder(rt, "cubepay", "", map[string]any{"invoice_id": "ref1"})
	if got == nil || got.ID != "new" {
		t.Fatalf("resolved = %+v, want newest cubepay order", got)
	}
	if gatewayCallbackHasOrderRef("", map[string]any{"pay": "callback", "gw": "cubepay"}) {
		t.Fatal("empty callback claims an order ref")
	}
	if !gatewayCallbackHasOrderRef("", map[string]any{"order_id": "old"}) {
		t.Fatal("order_id callback not recognised")
	}
	_ = http.MethodGet
}

// Round 11 item 5c: saveState skips the blob rewrite when clean.
func TestRound11SaveStateDirtyCheck(t *testing.T) {
	h := newShopHarness(t)
	// Persist once so the record exists, then reload clean.
	if err := h.ws.saveSalesBotState(h.ws.loadSalesBotState()); err != nil {
		t.Fatal(err)
	}
	st := h.ws.loadSalesBotState()
	// External writer lands a marker after our load.
	marker := h.ws.loadSalesBotState()
	marker.Users["999"] = &salesBotUser{ID: 999}
	if err := h.ws.db.SetSetting(salesBotStateSettingKey, marker); err != nil {
		t.Fatal(err)
	}
	// Clean save must not clobber it.
	if err := h.ws.saveSalesBotState(st); err != nil {
		t.Fatal(err)
	}
	if h.ws.loadSalesBotState().Users["999"] == nil {
		t.Fatal("clean saveState rewrote the blob over the marker")
	}
	// Dirty save persists.
	st.Users["888"] = &salesBotUser{ID: 888}
	if err := h.ws.saveSalesBotState(st); err != nil {
		t.Fatal(err)
	}
	if h.ws.loadSalesBotState().Users["888"] == nil {
		t.Fatal("dirty saveState did not persist")
	}
}

// Round 11 item 6: drained broadcast scopes unregister; future
// work sleeps until due; empty scopes expire after probes.
func TestRound11BroadcastScopeLifecycle(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		st.BroadcastQueue = append(st.BroadcastQueue,
			salesBroadcastRetry{ID: "b1", ChatID: 1001, Text: "hi", NextAt: now - 10},
			salesBroadcastRetry{ID: "b2", ChatID: 1002, Text: "hi", NextAt: now - 10},
		)
	})
	h.ws.registerBroadcastScope("")
	// Stop the background worker racing this test: drain directly.
	h.ws.broadcastMu.Lock()
	h.ws.broadcastScopes = map[string]bool{"": true}
	h.ws.broadcastNextDue = map[string]int64{"": 0}
	h.ws.broadcastMu.Unlock()
	if !h.ws.drainBroadcastScopeBatch("") {
		t.Fatal("batch not claimed")
	}
	if left := len(h.ws.loadSalesBotState().BroadcastQueue); left != 0 {
		t.Fatalf("queue left = %d, want 0", left)
	}
	h.ws.broadcastMu.Lock()
	_, registered := h.ws.broadcastScopes[""]
	h.ws.broadcastMu.Unlock()
	if registered {
		t.Fatal("drained scope still registered")
	}
	// Future work: no claim, next-due recorded, scope kept.
	h.seed(func(st *salesBotState) {
		st.BroadcastQueue = append(st.BroadcastQueue,
			salesBroadcastRetry{ID: "b3", ChatID: 1003, Text: "hi", NextAt: now + 3600})
	})
	h.ws.broadcastMu.Lock()
	h.ws.broadcastScopes = map[string]bool{"": true}
	h.ws.broadcastNextDue = map[string]int64{"": 0}
	h.ws.broadcastMu.Unlock()
	if h.ws.drainBroadcastScopeBatch("") {
		t.Fatal("future batch claimed early")
	}
	h.ws.broadcastMu.Lock()
	due := h.ws.broadcastNextDue[""]
	_, registered = h.ws.broadcastScopes[""]
	h.ws.broadcastMu.Unlock()
	if !registered || due != now+3600 {
		t.Fatalf("future scope registered=%v due=%d, want kept due %d", registered, due, now+3600)
	}
	// Empty scope expires after repeated empty probes.
	h.seed(func(st *salesBotState) { st.BroadcastQueue = nil })
	h.ws.broadcastMu.Lock()
	h.ws.broadcastScopes = map[string]bool{"ghost": true}
	h.ws.broadcastNextDue = map[string]int64{"ghost": 0}
	h.ws.broadcastEmpty = map[string]int{}
	h.ws.broadcastMu.Unlock()
	for i := 0; i < 5; i++ {
		h.ws.drainBroadcastScopeBatch("ghost")
	}
	h.ws.broadcastMu.Lock()
	_, registered = h.ws.broadcastScopes["ghost"]
	h.ws.broadcastMu.Unlock()
	if registered {
		t.Fatal("empty scope never unregistered")
	}
}
