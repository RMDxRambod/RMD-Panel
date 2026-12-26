package web

// Round 14 backend regressions (web surface). Item numbers refer
// to the round-14 audit list.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// scopedCallback drives a gateway callback on a reseller scope.
func scopedCallback(h *shopHarness, resellerID, query string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodGet,
		salesBotWebhookPath+"/"+resellerID+"?pay=callback&"+query, nil)
	req.Host = "panel.rmd.ir"
	w := httptest.NewRecorder()
	h.ws.BuildHandler().ServeHTTP(w, req)
	return w
}

// Item 1: a deleted reseller never comes back — stale update,
// wallet ensure and client creation all fail with a clear error —
// and a delete landing while a gateway verification is in flight
// is refused (retryable) instead of clearing the paid order.
func TestRound14DeletedResellerStaysDeleted(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	r := mtCreateReseller(t, h.ws, "r14-del", database.NodeModeOwn, database.BillingLegacy, 10)

	// In-flight callback blocks the delete.
	scoped := h.ws.loadSalesBotStateForScope(r.ID)
	scoped.Orders["ord-inflight"] = &salesBotOrder{
		ID: "ord-inflight", TelegramUserID: 222, Kind: "new",
		Status: "awaiting_payment", Price: 150000, CallbackInFlightAt: now,
	}
	h.ws.saveSalesBotStateForScope(r.ID, scoped)
	if err := h.ws.deleteResellerCascade(r, now); err == nil ||
		!strings.Contains(err.Error(), "پرداخت") {
		t.Fatalf("delete during in-flight verify = %v, want clear refusal", err)
	}
	if _, err := h.ws.db.GetReseller(r.ID); err != nil {
		t.Fatal("reseller deleted despite in-flight payment")
	}

	// Marker cleared (callback settled): delete proceeds.
	scoped = h.ws.loadSalesBotStateForScope(r.ID)
	scoped.Orders["ord-inflight"].CallbackInFlightAt = 0
	h.ws.saveSalesBotStateForScope(r.ID, scoped)
	if err := h.ws.deleteResellerCascade(r, now); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ws.db.GetReseller(r.ID); err == nil {
		t.Fatal("reseller still present after delete")
	}

	// Stale snapshot update does not resurrect.
	name := "zombie"
	_ = name
	if err := h.ws.updateReseller(r, resellerInput{Name: "zombie"},
		now, map[string]bool{"name": true}); err == nil {
		t.Fatal("updateReseller on deleted tenant succeeded")
	}
	if _, err := h.ws.db.GetReseller(r.ID); err == nil {
		t.Fatal("stale update resurrected the reseller")
	}

	// Wallet ensure for the deleted tenant creates nothing.
	if _, err := h.ws.ensureResellerWallet(r.ID, database.BillingPayg, now, 0); err == nil {
		t.Fatal("ensureResellerWallet for deleted tenant succeeded")
	}
	if wallet, _ := h.ws.db.GetResellerWallet(r.ID); wallet != nil {
		t.Fatalf("orphan wallet for deleted tenant: %+v", wallet)
	}

	// Client creation with the stale object is a hard stop.
	if _, err := h.ws.createResellerClient(r, resellerClientInput{
		Name: "x", Days: 30, ProfilePlan: "gaming",
	}, now); err == nil {
		t.Fatal("createResellerClient for deleted tenant succeeded")
	}
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 0 {
		t.Fatalf("clients created for deleted tenant: %d", len(clients))
	}
}

// Item 2: the panel-webhook address a reseller registers in a
// gateway's own panel carries the reseller scope, in the runtime
// helper and in the admin panel view alike.
func TestRound14GatewayWebhookURLScoped(t *testing.T) {
	h := newShopHarness(t)
	r := mtCreateReseller(t, h.ws, "r14-hook", database.NodeModeOwn, database.BillingLegacy, 10)
	r.BotEnabled = true
	r.BotToken = sbTestToken1
	if err := h.ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	h.ws.withResellerBotScope(r, func() {
		rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
		for _, gw := range []string{"blupal", "variza", "atlaspay", "rialit", "residesh"} {
			url := rt.gatewayWebhookURL(gw)
			if !strings.Contains(url, "/"+r.ID+"?pay=callback&gw="+gw) {
				t.Fatalf("gatewayWebhookURL(%s) = %q, want scoped", gw, url)
			}
		}
		view := h.ws.salesPanelView()
		gateways, _ := view["gateways"].([]salesGatewayView)
		found := false
		for _, gv := range gateways {
			if gv.ID == "blupal" {
				found = true
				if !strings.Contains(gv.WebhookURL, "/"+r.ID+"?pay=callback&gw=blupal") {
					t.Fatalf("panel view webhook_url = %q, want scoped", gv.WebhookURL)
				}
			}
		}
		if !found {
			t.Fatal("blupal missing from panel view")
		}
	})
	// Master scope stays unscoped.
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if url := rt.gatewayWebhookURL("blupal"); strings.Contains(url, "/"+r.ID) {
		t.Fatalf("master webhook URL leaked a reseller scope: %q", url)
	}
}

// r14ScopedOrder creates an awaiting online order in a reseller
// scope and returns it.
func r14ScopedOrder(t *testing.T, h *shopHarness, r *database.Reseller) *salesBotOrder {
	t.Helper()
	r18ServingNode(t, h.ws, r.ID) // round 18: own-mode sale needs a node
	scoped := h.ws.loadSalesBotStateForScope(r.ID)
	scoped.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "fa"}
	if scoped.Shop.Gateways == nil {
		scoped.Shop.Gateways = map[string]*salesGatewayConfig{}
	}
	scoped.Shop.Gateways["zarinpal"] = &salesGatewayConfig{
		Enabled: true, Fields: map[string]string{"merchant_id": "m-scoped"}}
	h.ws.saveSalesBotStateForScope(r.ID, scoped)
	var order *salesBotOrder
	h.ws.withResellerBotScope(r, func() {
		rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
		plan := service.SalesPlan{ID: "gaming-30", ProfilePlan: "gaming",
			Days: 30, TrafficGB: 50, Price: 150000, Enabled: true}
		var err error
		order, _, _, err = rt.createPlanOrder(rt.state.Users["222"], "new", plan,
			"", "", "online", "zarinpal", "")
		if err != nil {
			t.Fatalf("scoped order: %v", err)
		}
	})
	return order
}

func r14VerifyOK(t *testing.T) {
	t.Helper()
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		if strings.Contains(req.URL, "verify.json") {
			return 200, map[string]any{"data": map[string]any{
				"message": "Verified", "ref_id": float64(77)}}, nil
		}
		return 200, map[string]any{"data": map[string]any{"authority": "AR14"}}, nil
	})
}

// Item 3a: reseller disabled (bot off, token cleared) mid-payment:
// the callback still verifies and the money returns to the
// buyer's master wallet instead of stranding at the gateway.
func TestRound14DisabledResellerCallbackRefunds(t *testing.T) {
	h := newShopHarness(t)
	r14VerifyOK(t)
	r := mtCreateReseller(t, h.ws, "r14-off", database.NodeModeOwn, database.BillingLegacy, 10)
	r.BotEnabled = true
	r.BotToken = sbTestToken1
	if err := h.ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	order := r14ScopedOrder(t, h, r)

	// Disabled + bot off + token cleared while the buyer pays.
	r.Enabled = false
	r.BotEnabled = false
	r.BotToken = ""
	if err := h.ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	w := scopedCallback(h, r.ID, "gw=zarinpal&order="+order.ID+"&Authority=AR14&Status=OK")
	if !strings.Contains(w.Body.String(), "برگشت") {
		t.Fatalf("callback page does not say the money returned: %q", w.Body.String())
	}
	if got := h.user(222); got == nil || got.WalletBalance != 150000 {
		t.Fatalf("master wallet after refund = %+v, want 150000", got)
	}
	scoped := h.ws.loadSalesBotStateForScope(r.ID)
	if o := scoped.Orders[order.ID]; o == nil || o.Status != "rejected" || !o.ExternalRefunded {
		t.Fatalf("scoped order after refund = %+v", o)
	}
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 0 {
		t.Fatal("disabled reseller provisioned a subscription")
	}
	// Repeat callback: no second refund.
	scopedCallback(h, r.ID, "gw=zarinpal&order="+order.ID+"&Authority=AR14&Status=OK")
	if got := h.user(222).WalletBalance; got != 150000 {
		t.Fatalf("repeat callback refunded twice: %d", got)
	}
}

// Item 3b: reseller deleted mid-verification (direct delete
// bypassing the in-flight guard): verified money still returns.
func TestRound14DeletedMidVerifyRefunds(t *testing.T) {
	h := newShopHarness(t)
	r := mtCreateReseller(t, h.ws, "r14-gone", database.NodeModeOwn, database.BillingLegacy, 10)
	r.BotEnabled = true
	r.BotToken = sbTestToken1
	if err := h.ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		if strings.Contains(req.URL, "verify.json") {
			// The tenant vanishes while verification runs.
			_ = h.ws.db.DeleteReseller(r.ID)
			return 200, map[string]any{"data": map[string]any{
				"message": "Verified", "ref_id": float64(78)}}, nil
		}
		return 200, map[string]any{"data": map[string]any{"authority": "AR14"}}, nil
	})
	order := r14ScopedOrder(t, h, r)
	w := scopedCallback(h, r.ID, "gw=zarinpal&order="+order.ID+"&Authority=AR14&Status=OK")
	if !strings.Contains(w.Body.String(), "برگشت") {
		t.Fatalf("callback page does not say the money returned: %q", w.Body.String())
	}
	if got := h.user(222); got == nil || got.WalletBalance != 150000 {
		t.Fatalf("master wallet after mid-verify delete = %+v, want 150000", got)
	}
}

// Item 4: reseller-bot trial is scope-bound (a master trial is
// never re-linked or transferred) and obeys caps/suspension like
// a paid provision.
func TestRound14ResellerTrialScopedAndCapped(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	// Existing MASTER trial for buyer 222.
	masterTrial := database.Client{
		ID: "r14-master-trial", Name: "trial tg-222", Token: "tok-master-trial",
		Note: "tg-trial:222 profile:gaming", Enabled: true,
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(72 * time.Hour),
	}
	if err := h.ws.db.SaveClient(masterTrial); err != nil {
		t.Fatal(err)
	}
	h.ws.clients.Reload()

	r := mtCreateReseller(t, h.ws, "r14-trial", database.NodeModeOwn, database.BillingLegacy, 10)
	r19Node(t, h.ws, "gw-r14-trial", r.ID, "n-r14-trial")
	r.BotEnabled = true
	r.BotToken = sbTestToken1
	r.BotTrialDays = 3
	r.AllowedPlans = []string{"gaming"}
	if err := h.ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	scoped := h.ws.loadSalesBotStateForScope(r.ID)
	scoped.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "fa"}
	h.ws.saveSalesBotStateForScope(r.ID, scoped)

	h.ws.withResellerBotScope(r, func() {
		rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
		rt.finishTrial(222, "fa", &tgUser{ID: 222, Username: "buyer"})
	})
	// Master trial untouched; a new scoped trial exists, owned.
	mt, err := h.ws.db.GetClientRaw(masterTrial.ID)
	if err != nil || mt.OwnerResellerID != "" {
		t.Fatalf("master trial ownership transferred: %+v err=%v", mt, err)
	}
	clients, _ := h.ws.clients.ListClients()
	var scopedTrial *database.Client
	for i := range clients {
		if clients[i].OwnerResellerID == r.ID {
			scopedTrial = &clients[i]
		}
	}
	if scopedTrial == nil {
		t.Fatal("no reseller-owned trial client created")
	}
	if !strings.Contains(scopedTrial.Note, "tg-trial:"+r.ID+":222") {
		t.Fatalf("scoped trial note = %q, want scoped marker", scopedTrial.Note)
	}
	_ = now

	// Cap: MaxUsers already reached -> no trial for a new buyer.
	r2 := mtCreateReseller(t, h.ws, "r14-cap", database.NodeModeOwn, database.BillingLegacy, 1)
	r2.BotEnabled = true
	r2.BotToken = sbTestToken1
	r2.BotTrialDays = 3
	if err := h.ws.db.SaveReseller(*r2); err != nil {
		t.Fatal(err)
	}
	if err := h.ws.db.SaveClient(database.Client{
		ID: "r14-cap-owned", Name: "owned", Token: "tok-cap",
		OwnerResellerID: r2.ID, Enabled: true, CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(30 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	h.ws.clients.Reload()
	before, _ := h.ws.clients.ListClients()
	h.ws.withResellerBotScope(r2, func() {
		rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
		rt.finishTrial(333, "fa", &tgUser{ID: 333, Username: "buyer2"})
		if _, claimed := rt.state.TrialClaims["333"]; claimed {
			t.Fatal("trial claimed despite the user cap")
		}
	})
	after, _ := h.ws.clients.ListClients()
	if len(after) != len(before) {
		t.Fatalf("trial provisioned past cap: %d -> %d clients", len(before), len(after))
	}

	// Suspension: PAYG wallet empty -> service inactive -> no trial.
	r3 := mtCreateReseller(t, h.ws, "r14-susp", database.NodeModeOwn, database.BillingPayg, 10)
	r3.BotEnabled = true
	r3.BotToken = sbTestToken1
	r3.BotTrialDays = 3
	if err := h.ws.db.SaveReseller(*r3); err != nil {
		t.Fatal(err)
	}
	before, _ = h.ws.clients.ListClients()
	h.ws.withResellerBotScope(r3, func() {
		rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
		rt.finishTrial(444, "fa", &tgUser{ID: 444, Username: "buyer3"})
		if _, claimed := rt.state.TrialClaims["444"]; claimed {
			t.Fatal("trial claimed despite suspension")
		}
	})
	after, _ = h.ws.clients.ListClients()
	if len(after) != len(before) {
		t.Fatalf("trial provisioned while suspended: %d -> %d clients", len(before), len(after))
	}
}

// Item 5: concurrent additional-admin creates all land, and a
// delete racing an update never resurrects the account.
func TestRound14AdminCRUDConcurrent(t *testing.T) {
	ws, h, tok, cleanup := panelMulti(t)
	defer cleanup()

	const n = 8
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf(
				`{"username":"r14op%d","password":"Zx7-quiet-lantern-%d","role":"operator","current_password":%q}`,
				i, i, testAdminPassword)
			codes[i] = postJSON(t, h, "/api/admins", body, tok).Code
		}(i)
	}
	wg.Wait()
	for i, code := range codes {
		if code != http.StatusCreated {
			t.Fatalf("concurrent create %d = %d, want 201", i, code)
		}
	}
	if got := len(ws.loadPanelAdmins()); got != n {
		t.Fatalf("admins after concurrent creates = %d, want %d (a create was lost)", got, n)
	}

	// Delete vs update race: once the delete succeeds, the
	// account is gone for good.
	for round := 0; round < 5; round++ {
		user := fmt.Sprintf("r14victim%d", round)
		body := fmt.Sprintf(
			`{"username":%q,"password":"Zx7-quiet-lantern-v","role":"operator","current_password":%q}`,
			user, testAdminPassword)
		if w := postJSON(t, h, "/api/admins", body, tok); w.Code != http.StatusCreated {
			t.Fatalf("seed victim = %d %s", w.Code, w.Body.String())
		}
		var delCode, updCode int
		wg.Add(2)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodDelete, "/api/admins/"+user,
				strings.NewReader(fmt.Sprintf(`{"current_password":%q}`, testAdminPassword)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			delCode = w.Code
		}()
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPut, "/api/admins/"+user,
				strings.NewReader(fmt.Sprintf(
					`{"role":"admin","enabled":true,"current_password":%q}`, testAdminPassword)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			updCode = w.Code
		}()
		wg.Wait()
		if delCode != http.StatusOK {
			t.Fatalf("round %d delete = %d (update %d), want 200", round, delCode, updCode)
		}
		for _, a := range ws.loadPanelAdmins() {
			if a.Username == user {
				t.Fatalf("round %d: deleted admin resurrected by racing update (update %d)", round, updCode)
			}
		}
	}
}

// Item 6 (web half): wallet.charged is emitted only after the
// state carrying the movement commits.
func TestRound14WalletEventAfterCommit(t *testing.T) {
	h := newShopHarness(t)
	if err := h.ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		st.Webhooks = append(st.Webhooks, database.PublicWebhook{
			ID: "r14-wh", URL: "https://example.invalid/hook", Enabled: true,
			Events: []string{"wallet.charged", "order.paid"},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	outbox := func() []database.PublicWebhookOutbox {
		return h.ws.db.LoadPublicAPIState().Outbox
	}
	rt := r7Runtime(h)
	u := r7User(rt, 222, 0)
	_ = u
	if _, ok := rt.walletMove(222, 5000, "gift", "gift:r14"); !ok {
		t.Fatal("walletMove failed")
	}
	if got := len(outbox()); got != 0 {
		t.Fatalf("event emitted before commit: %d outbox entries", got)
	}
	if err := rt.saveState(); err != nil {
		t.Fatal(err)
	}
	entries := outbox()
	if len(entries) != 1 || entries[0].Event != "wallet.charged" {
		t.Fatalf("outbox after commit = %+v, want one wallet.charged", entries)
	}
	// A discarded runtime (no save) emits nothing.
	rt2 := r7Runtime(h)
	if _, ok := rt2.walletMove(222, 7000, "gift", "gift:r14b"); !ok {
		t.Fatal("walletMove 2 failed")
	}
	if got := len(outbox()); got != 1 {
		t.Fatalf("unsaved movement emitted: %d outbox entries", got)
	}
}

// Item 7: dashboard-session idempotency is per admin — the same
// Idempotency-Key from two admins runs both operations.
func TestRound14SessionIdempotencyPerAdmin(t *testing.T) {
	ws, h, _, cleanup := panelMulti(t)
	defer cleanup()
	tokA := ws.sessions.CreateFor(service.SessionIdentity{Username: "admin-a", Role: roleAdmin})
	tokB := ws.sessions.CreateFor(service.SessionIdentity{Username: "admin-b", Role: roleAdmin})
	hdr := map[string]string{"Idempotency-Key": "r14-shared-key"}
	w := pubReq(t, h, "POST", "/api/v2/wallet/424242/adjust", `{"delta":100000}`, tokA, hdr)
	if w.Code != http.StatusOK {
		t.Fatalf("admin A adjust = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v2/wallet/424242/adjust", `{"delta":100000}`, tokB, hdr)
	if w.Code != http.StatusOK {
		t.Fatalf("admin B adjust = %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Idempotency-Replayed") == "true" {
		t.Fatal("admin B replayed admin A's response (shared session namespace)")
	}
	w = pubReq(t, h, "GET", "/api/v1/wallet/424242", "", tokA, nil)
	if got := pubData(t, w)["balance_toman"]; got != float64(200000) {
		t.Fatalf("balance = %v, want 200000 (both admins applied)", got)
	}
	// Same admin retry still replays.
	w = pubReq(t, h, "POST", "/api/v2/wallet/424242/adjust", `{"delta":100000}`, tokA, hdr)
	if w.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatal("same-admin retry did not replay")
	}
}

// Item 8: a disabled bot drains nothing (queue and attempts
// untouched, scope kept), and a scheduled broadcast that only
// partially fits the queue keeps its tail pending instead of
// stamping SentAt.
func TestRound14BroadcastDisabledAndScheduledPending(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		st.BroadcastQueue = append(st.BroadcastQueue,
			salesBroadcastRetry{ID: "r14-b1", ChatID: 1001, Text: "hi", NextAt: now - 10},
			salesBroadcastRetry{ID: "r14-b2", ChatID: 1002, Text: "hi", NextAt: now - 10},
		)
	})
	// Disable the master bot.
	bot := h.ws.loadMasterSalesBot()
	bot.Enabled = false
	if err := h.ws.db.SetSetting(salesBotSettingKey, bot); err != nil {
		t.Fatal(err)
	}
	h.ws.broadcastMu.Lock()
	h.ws.broadcastScopes = map[string]bool{"": true}
	h.ws.broadcastNextDue = map[string]int64{"": 0}
	h.ws.broadcastMu.Unlock()
	if h.ws.drainBroadcastScopeBatch("") {
		t.Fatal("disabled bot claimed a broadcast batch")
	}
	queue := h.ws.loadSalesBotState().BroadcastQueue
	if len(queue) != 2 || queue[0].Attempts != 0 || queue[1].Attempts != 0 {
		t.Fatalf("queue after disabled drain = %+v, want untouched", queue)
	}
	h.ws.broadcastMu.Lock()
	_, registered := h.ws.broadcastScopes[""]
	h.ws.broadcastMu.Unlock()
	if !registered {
		t.Fatal("disabled scope unregistered; queue would be stranded")
	}
	// Re-enable: the same queue drains.
	bot.Enabled = true
	if err := h.ws.db.SetSetting(salesBotSettingKey, bot); err != nil {
		t.Fatal(err)
	}
	h.ws.broadcastMu.Lock()
	h.ws.broadcastNextDue = map[string]int64{"": 0}
	h.ws.broadcastMu.Unlock()
	if !h.ws.drainBroadcastScopeBatch("") {
		t.Fatal("re-enabled bot did not drain")
	}
	if left := len(h.ws.loadSalesBotState().BroadcastQueue); left != 0 {
		t.Fatalf("queue after re-enable drain = %d, want 0", left)
	}

	// Scheduled: queue nearly full, only part of the audience fits.
	rulesVer := r7Runtime(h).rulesVersion()
	h.seed(func(st *salesBotState) {
		for _, id := range []int64{2001, 2002, 2003} {
			st.Users[fmt.Sprint(id)] = &salesBotUser{ID: id, Lang: "fa",
				RulesAcceptedAt: now, RulesVersion: rulesVer}
		}
		st.BroadcastQueue = nil
		for i := 0; i < broadcastQueueCap-1; i++ {
			st.BroadcastQueue = append(st.BroadcastQueue, salesBroadcastRetry{
				ID: fmt.Sprintf("filler-%d", i), ChatID: 9999, Text: "x", NextAt: now + 3600,
			})
		}
		st.Shop.Scheduled = []salesScheduledBroadcast{{
			ID: "r14-sched", Audience: "all", Text: "hello", SendAt: now - 10,
		}}
	})
	rt := r7Runtime(h)
	rt.runDueShopJobs()
	if err := rt.saveState(); err != nil {
		t.Fatal(err)
	}
	item := h.ws.loadSalesBotState().Shop.Scheduled[0]
	if item.SentAt != 0 {
		t.Fatalf("partial scheduled stamped SentAt=%d (tail lost)", item.SentAt)
	}
	if item.SentCount != 1 || len(item.PendingIDs) != 2 || item.DroppedCount != 2 {
		t.Fatalf("partial scheduled = %+v, want 1 queued / 2 pending", item)
	}
	// Audience order is map order: whichever recipient fit first,
	// the two pending ones are exactly the tail that must queue.
	pending := append([]int64(nil), item.PendingIDs...)
	h.seed(func(st *salesBotState) { st.BroadcastQueue = nil })
	rt = r7Runtime(h)
	rt.state.Shop.Scheduled[0].SendAt = now - 10
	rt.runDueShopJobs()
	if err := rt.saveState(); err != nil {
		t.Fatal(err)
	}
	st := h.ws.loadSalesBotState()
	item = st.Shop.Scheduled[0]
	if item.SentAt == 0 || item.SentCount != 3 || len(item.PendingIDs) != 0 || item.DroppedCount != 0 {
		t.Fatalf("completed scheduled = %+v, want SentAt set, 3 queued, none pending", item)
	}
	seen := map[int64]int{}
	for _, q := range st.BroadcastQueue {
		seen[q.ChatID]++
	}
	for _, id := range pending {
		if seen[id] != 1 {
			t.Fatalf("pending recipient %d queued %d times, want 1", id, seen[id])
		}
	}
}

// Item 9: custom top-up limits bind the mini-app, preset buttons
// and the order core; displays quote the custom range.
func TestRound14TopupLimitsEverywhere(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	h.seed(func(st *salesBotState) {
		st.Shop.MinCharge = 100000
		st.Shop.MaxCharge = 200000
		st.Shop.ChargeAmounts = []int64{50000, 150000, 500000}
	})
	rt := r7Runtime(h)
	u := rt.state.Users["222"]
	if u == nil {
		u = r7User(rt, 222, 0)
	}
	for _, amount := range []int64{50000, 250000} {
		if _, _, _, err := rt.createTopupOrder(u, amount, "card", "", "receipt"); err == nil {
			t.Fatalf("topup %d accepted outside custom limits", amount)
		}
	}
	if _, _, _, err := rt.createTopupOrder(u, 150000, "card", "", "receipt"); err != nil {
		t.Fatalf("topup inside custom limits refused: %v", err)
	}
	// Mini-app state quotes the custom range.
	state := rt.miniAppState(u)
	if state["topup_min"] != int64(100000) || state["topup_max"] != int64(200000) {
		t.Fatalf("miniapp topup range = %v..%v, want custom 100000..200000",
			state["topup_min"], state["topup_max"])
	}
	// Preset screen offers only the in-range amount.
	h.fake.reset()
	h.cb(222, "buyer", "wallet:topup")
	if got := h.fake.callbackDataIn(222, "topup:amount:150000"); got == "" {
		t.Fatal("in-range preset missing from topup screen")
	}
	if got := h.fake.callbackDataIn(222, "topup:amount:50000"); got != "" {
		t.Fatal("below-minimum preset offered")
	}
	if got := h.fake.callbackDataIn(222, "topup:amount:500000"); got != "" {
		t.Fatal("above-maximum preset offered")
	}
	// A stale below-minimum button does not reach pay choice.
	h.cb(222, "buyer", "topup:amount:50000")
	if user := h.user(222); user != nil && user.SessionState == "topup_pay_choice" {
		t.Fatal("stale preset reached pay choice outside custom limits")
	}
}
