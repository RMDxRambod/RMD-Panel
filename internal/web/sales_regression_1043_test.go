package web

import (
	"context"
	"crypto/md5"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// 1: a user-supplied "free" pay method never settles a priced order.
func TestRegressionFreePurchaseRejected(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	u := rt.state.Users["222"]
	plan := rt.bot.Plans[0]
	if _, _, _, err := rt.createPlanOrder(u, "buy", plan, "", "", "free", "", ""); err == nil {
		t.Fatal("free plan order with due>0 accepted")
	}
	if _, _, _, err := rt.createTopupOrder(u, 100000, "free", "", ""); err == nil {
		t.Fatal("free topup accepted")
	}
	if _, _, _, err := rt.createPanelOrder(u, "panel", 500000, "free", "", ""); err == nil {
		t.Fatal("free panel purchase accepted")
	}
	if _, _, _, err := rt.createPanelOrder(u, "panel_trial", 1000, "free", "", ""); err == nil {
		t.Fatal("free panel_trial with amount>0 accepted")
	}
}

// 2: a state that failed to load is never saved back over the store.
func TestRegressionLoadErrorStateNotSaved(t *testing.T) {
	h := newShopHarness(t)
	st := &salesBotState{loadErr: errors.New("boom")}
	if err := h.ws.saveSalesBotState(st); err == nil {
		t.Fatal("save of load-failed state succeeded")
	}
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.state.loadErr = errors.New("boom")
	if err := rt.saveState(); err == nil {
		t.Fatal("rt.saveState swallowed load error")
	}
	if err := rt.settlePaidOrder(&salesBotOrder{ID: "x", Status: "pending"}); err == nil {
		t.Fatal("settle on load-failed state succeeded")
	}
}

// 3: PAYG amount cap / overflow and idempotent concurrent credit.
func TestRegressionPaygCapAndConcurrentCredit(t *testing.T) {
	if _, err := paygAmountMicro(paygMaxAmountToman + 1); err == nil {
		t.Fatal("over-cap amount accepted")
	}
	if _, err := paygAmountMicro(-5); err == nil {
		t.Fatal("negative amount accepted")
	}
	h := newShopHarness(t)
	r := database.Reseller{ID: sbRandomHex(8), Username: "payg1", Enabled: true,
		CreatedAt: time.Now().Unix(), UpdatedAt: time.Now().Unix()}
	if err := h.ws.db.SaveReseller(r); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = h.ws.creditResellerWallet(r.ID, 10000, "test", "ord-conc", now, "")
		}()
	}
	wg.Wait()
	wallet, err := h.ws.db.GetResellerWallet(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if wallet.BalanceMicro != 10000*paygMicro {
		t.Fatalf("concurrent same-order credit balance = %d, want %d", wallet.BalanceMicro, 10000*paygMicro)
	}
	if _, _, err := h.ws.creditResellerWallet(r.ID, paygMaxAmountToman+1, "test", "ord-big", now, ""); err == nil {
		t.Fatal("over-cap credit accepted")
	}
}

// 4: corrupt scope-swap backup is kept and reported, never dropped.
func TestRegressionCorruptScopeBackupKept(t *testing.T) {
	h := newShopHarness(t)
	if err := h.ws.db.SetSettingRaw(salesScopeSwapBackupKey, json.RawMessage(`"{broken"`)); err != nil {
		t.Fatal(err)
	}
	if err := h.ws.recoverSalesScopeSwap(); err == nil {
		t.Fatal("corrupt backup recovered without error")
	}
	raw, ok, err := h.ws.db.GetSettingRaw(salesScopeSwapBackupKey)
	if err != nil || !ok || !strings.Contains(string(raw), "broken") {
		t.Fatalf("corrupt backup was dropped: %q ok=%v err=%v", raw, ok, err)
	}
}

// 6: mini-app page escapes interpolated values and guards requests.
func TestRegressionMiniAppEscapesAndGuards(t *testing.T) {
	for _, want := range []string{"const esc =", "apiBusy", "b.disabled = true", "esc(p.label)", "esc(m.text)"} {
		if !strings.Contains(miniAppHTML, want) {
			t.Errorf("mini-app page missing %q", want)
		}
	}
}

// 7: reseller webhook rejects empty secret and disabled bot.
func TestRegressionResellerWebhookGates(t *testing.T) {
	h := newShopHarness(t)
	r := database.Reseller{ID: sbRandomHex(8), Username: "rw1", Enabled: true,
		BotEnabled: true, BotToken: sbTestToken1, CreatedAt: time.Now().Unix()}
	if err := h.ws.db.SaveReseller(r); err != nil {
		t.Fatal(err)
	}
	call := func() int {
		req := httptest.NewRequest(http.MethodPost,
			salesBotWebhookPath+"/"+r.ID, strings.NewReader(`{"update_id":1}`))
		w := httptest.NewRecorder()
		h.ws.handleResellerSalesBotWebhook(w, req)
		return w.Code
	}
	if code := call(); code != http.StatusForbidden {
		t.Fatalf("empty secret webhook = %d, want 403", code)
	}
	r.BotWebhookSecret = "s3cret"
	r.BotEnabled = false
	if err := h.ws.db.SaveReseller(r); err != nil {
		t.Fatal(err)
	}
	if code := call(); code != http.StatusNotFound {
		t.Fatalf("disabled bot webhook = %d, want 404", code)
	}
}

// 9: inherited reseller plans filter by ProfilePlan, not plan ID.
func TestRegressionInheritedPlansByProfile(t *testing.T) {
	r := &database.Reseller{AllowedPlans: []string{"gaming"}}
	master := []service.SalesPlan{
		{ID: "gaming-30", ProfilePlan: "gaming", Price: 150000, Enabled: true},
		{ID: "other-30", ProfilePlan: "other", Price: 90000, Enabled: true},
	}
	got := inheritedResellerPlans(r, master)
	if len(got) != 1 || got[0].ID != "gaming-30" {
		t.Fatalf("inherited plans = %+v", got)
	}
}

// 10: reseller subscription/DoH links use the reseller SubDomain.
func TestRegressionResellerSubDomainLinks(t *testing.T) {
	h := newShopHarness(t)
	r := database.Reseller{ID: sbRandomHex(8), Username: "sd1", Enabled: true,
		SubDomain: "sub.reseller.ir", CreatedAt: time.Now().Unix()}
	if err := h.ws.db.SaveReseller(r); err != nil {
		t.Fatal(err)
	}
	seedReadyTransport(t, h.ws, "sub.reseller.ir")
	client := &database.Client{ID: "c1", Token: "tok1", OwnerResellerID: r.ID}
	if link := h.ws.subscriptionLinkForClient(client); !strings.Contains(link, "sub.reseller.ir") {
		t.Fatalf("subscription link = %q", link)
	}
	if doh := h.ws.dohURLForClient(client); !strings.Contains(doh, "sub.reseller.ir") {
		t.Fatalf("doh url = %q", doh)
	}
}

// 11: Plisio underpayment is rejected even with a valid signature.
func TestRegressionPlisioUnderpaymentRejected(t *testing.T) {
	def, cfg := gwTestCfg("plisio", map[string]string{"api_key": "key1", "toman_per_trx": "10000"})
	params := map[string]any{
		"amount": "1.0", "currency": "TRX", "order_number": "ord1",
		"status": "completed", "txn_id": "txn1",
	}
	serialized := `a:5:{s:6:"amount";s:3:"1.0";s:8:"currency";s:3:"TRX";` +
		`s:12:"order_number";s:4:"ord1";s:6:"status";s:9:"completed";` +
		`s:6:"txn_id";s:4:"txn1";}`
	params["verify_hash"] = gwHMACHex(md5.New, "key1", []byte(serialized))
	if ok, _ := gwTestVerify(def, cfg, "txn1", params, nil, nil, ""); ok {
		t.Fatal("plisio underpayment accepted")
	}
}

// 12+18: callback attempt window resets; disabled gateway exception.
func TestRegressionCallbackWindowAndDisabledGateway(t *testing.T) {
	order := &salesBotOrder{CallbackAttempts: 10, CallbackWindowAt: 1000, CreatedAt: 500}
	if !callbackAttemptsExhausted(order, 2000) {
		t.Fatal("attempts inside window not exhausted")
	}
	if callbackAttemptsExhausted(order, 1000+3601) {
		t.Fatal("attempts still exhausted after window")
	}
	cfg := &salesGatewayConfig{Enabled: false, DisabledAt: 1000}
	if !gatewayCallbackAllowed(cfg, &salesBotOrder{CreatedAt: 999}) {
		t.Fatal("pre-disable order blocked")
	}
	if gatewayCallbackAllowed(cfg, &salesBotOrder{CreatedAt: 1000}) {
		t.Fatal("post-disable order allowed")
	}
	if gatewayCallbackAllowed(&salesGatewayConfig{Enabled: false}, &salesBotOrder{CreatedAt: 1}) {
		t.Fatal("legacy disabled gateway allowed")
	}
	setGatewayEnabled(cfg, true, 2000)
	if !cfg.Enabled || cfg.DisabledAt != 0 {
		t.Fatal("enable did not clear DisabledAt")
	}
	setGatewayEnabled(cfg, false, 3000)
	if cfg.Enabled || cfg.DisabledAt != 3000 {
		t.Fatal("disable did not stamp DisabledAt")
	}
}

// 14: concurrent idempotent requests execute exactly once.
func TestRegressionPublicIdempotencyConcurrent(t *testing.T) {
	h := newShopHarness(t)
	var runs atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/public/v1/x", nil)
			req.Header.Set("Idempotency-Key", "k1")
			w := httptest.NewRecorder()
			h.ws.pubIdempotent(w, req, &pubIdentity{}, func(w http.ResponseWriter) {
				runs.Add(1)
				pubOK(w, http.StatusOK, map[string]any{"ok": true})
			})
		}()
	}
	wg.Wait()
	if runs.Load() != 1 {
		t.Fatalf("idempotent handler ran %d times", runs.Load())
	}
}

// 15: cashback is on the external share only, exactly once.
func TestRegressionCashbackExternalOnce(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	h.seed(func(st *salesBotState) { st.Shop.CardCashbackPercent = 10 })
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	order := &salesBotOrder{ID: "cb1", Kind: "buy", TelegramUserID: 222,
		Price: 150000, WalletUsed: 50000, PayMethod: "wallet_card", Status: "approved"}
	rt.afterOrderApproved(order)
	rt.afterOrderApproved(order)
	if got := rt.state.Users["222"].WalletBalance; got != 10000 {
		t.Fatalf("cashback balance = %d, want 10000 (10%% of external 100000, once)", got)
	}
}

// 15b: card auto-approve measures from the latest receipt, not creation.
func TestRegressionCardAutoApproveFromReceipt(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		st.Shop.CardAutoMinutes = 30
		st.Orders["o1"] = &salesBotOrder{ID: "o1", Kind: "topup", TelegramUserID: 222,
			Price: 100000, PayMethod: "card", Status: "pending",
			CreatedAt: now - 7200, UpdatedAt: now - 60}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.now = now
	rt.runDueShopJobs()
	st := h.ws.loadSalesBotState()
	if st.Orders["o1"].Status != "pending" {
		t.Fatalf("order auto-approved from CreatedAt: %s", st.Orders["o1"].Status)
	}
}

// 16: panel false-success and validation fixes.
func TestRegressionPanelActions(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	if _, err := panelDo(t, h.ws, "order_decide", map[string]any{"id": "x", "action": "maybe"}); err == nil {
		t.Fatal("order_decide accepted invalid action")
	}
	if _, err := panelDo(t, h.ws, "coupon_delete", map[string]any{"code": "nope"}); err == nil {
		t.Fatal("coupon_delete of missing coupon succeeded")
	} else if pe, ok := err.(*panelActionError); !ok || pe.status != http.StatusNotFound {
		t.Fatalf("coupon_delete error = %v, want 404", err)
	}
	if _, err := panelDo(t, h.ws, "broadcast_cancel", map[string]any{"id": "nope"}); err == nil {
		t.Fatal("broadcast_cancel of missing item succeeded")
	}
	if _, err := panelDo(t, h.ws, "user_block", map[string]any{"user_id": 424242, "blocked": true}); err == nil {
		t.Fatal("user_block of missing user succeeded")
	}
	h.seed(func(st *salesBotState) {
		st.Tickets["7"] = &salesTicket{ID: 7, TelegramUserID: 222, Status: "closed"}
		st.Shop.Scheduled = []salesScheduledBroadcast{{ID: "s1", Text: "hi", SendAt: 9999999999}}
		st.Shop.LastDailyReportAt = 12345
	})
	if _, err := panelDo(t, h.ws, "ticket_reply", map[string]any{"id": 7, "text": "hi"}); err == nil {
		t.Fatal("reply to closed ticket succeeded")
	} else if pe, ok := err.(*panelActionError); !ok || pe.status != http.StatusConflict {
		t.Fatalf("ticket_reply error = %v, want 409", err)
	}
	if _, err := panelDo(t, h.ws, "bulk_users", map[string]any{
		"mode": "bogus", "amount": 1000, "confirm": true}); err == nil {
		t.Fatal("bulk_users accepted invalid mode")
	}
	// Bulk idempotency: same key charges once.
	for i := 0; i < 2; i++ {
		if _, err := panelDo(t, h.ws, "bulk_users", map[string]any{
			"mode": "bot", "amount": 5000, "confirm": true, "idempotency_key": "bulk-1"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := h.user(222).WalletBalance; got != 5000 {
		t.Fatalf("bulk charged %d, want 5000 once", got)
	}
	// save_shop preserves server-owned fields.
	if _, err := panelDo(t, h.ws, "save_shop", map[string]any{"campaign_percent": 3}); err != nil {
		t.Fatal(err)
	}
	st := h.ws.loadSalesBotState()
	if len(st.Shop.Scheduled) != 1 || st.Shop.LastDailyReportAt != 12345 {
		t.Fatalf("save_shop wiped server-owned fields: %+v", st.Shop)
	}
	if csvSafe("=2+2") != "'=2+2" || csvSafe("@x") != "'@x" || csvSafe("ok") != "ok" {
		t.Fatal("csvSafe broken")
	}
}

// 19: group messages create no user; feature gates bind legacy paths;
// broadcast audience dedupes and skips disabled resellers.
func TestRegressionGroupGateBroadcast(t *testing.T) {
	h := newShopHarness(t)
	body := `{"update_id":900,"message":{"message_id":1,"from":{"id":555,"username":"g","first_name":"G"},"chat":{"id":-100,"type":"supergroup"},"text":"/start"}}`
	sbWebhook(t, h.ws, h.secret, body)
	if u := h.ws.loadSalesBotState().Users["555"]; u != nil {
		t.Fatal("group message created a user record")
	}
	h.accept(222, "buyer")
	h.seed(func(st *salesBotState) {
		if st.Shop.Features == nil {
			st.Shop.Features = map[string]bool{}
		}
		st.Shop.Features["wallet"] = false
	})
	h.fake.reset()
	h.msg(222, "buyer", "/wallet")
	if strings.Contains(h.fake.lastTextTo(222), "موجودی") && strings.Contains(h.fake.lastTextTo(222), "تومان") {
		t.Fatalf("disabled wallet opened via /wallet: %q", h.fake.lastTextTo(222))
	}
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	now := time.Now().Unix()
	for _, r := range []database.Reseller{
		{ID: sbRandomHex(8), Username: "b1", Enabled: true, TelegramUserID: "777", CreatedAt: now},
		{ID: sbRandomHex(8), Username: "b2", Enabled: true, TelegramUserID: "777", CreatedAt: now},
		{ID: sbRandomHex(8), Username: "b3", Enabled: false, TelegramUserID: "888", CreatedAt: now},
	} {
		if err := h.ws.db.SaveReseller(r); err != nil {
			t.Fatal(err)
		}
	}
	aud := rt.broadcastAudience("resellers")
	if len(aud) != 1 || aud[0].ID != 777 {
		t.Fatalf("reseller audience = %+v, want one deduped active owner", aud)
	}
	// Antispam keys are scope+user.
	rt.state.Shop.AntispamMax = 100
	rt.state.Shop.AntispamWin = 60
	rt.ws.salesScope = "scope-a"
	for i := 0; i < 3; i++ {
		rt.antispamBlocked(999)
	}
	found := false
	antispamMu.Lock()
	for k := range antispamHits {
		if k == "scope-a|999" {
			found = true
		}
	}
	antispamMu.Unlock()
	if !found {
		t.Fatal("antispam key is not scope+user")
	}
}

// 19b: scheduled broadcast with zero deliveries is not marked sent.
func TestRegressionScheduledBroadcastZeroSent(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		st.Shop.Scheduled = []salesScheduledBroadcast{
			{ID: "z1", Audience: "buyers", Text: "hi", SendAt: now - 10}}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.now = now
	rt.runDueShopJobs()
	st := h.ws.loadSalesBotState()
	if st.Shop.Scheduled[0].SentAt != 0 {
		t.Fatal("zero-delivery broadcast marked sent")
	}
}

// 20: wallet.charged is emitted on a wallet credit and the delivery
// record is stored; a failed record surfaces in the delivery.
func TestRegressionWalletChargedEvent(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	var gotEvent atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		gotEvent.Store(payload["event"])
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	wh := database.PublicWebhook{ID: "wh1", URL: srv.URL, Enabled: true,
		Events: []string{"wallet.charged", "ticket.replied"}, Secret: "0123456789abcdef"}
	if err := h.ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		st.Webhooks = append(st.Webhooks, wh)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.walletMove(222, 5000, "topup_card", "ord-ev")
	// Round 14: the event fires after the state commits.
	if err := rt.saveState(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if v := gotEvent.Load(); v == "wallet.charged" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("wallet.charged not delivered, got %v", gotEvent.Load())
}

// 8: trial panel caps are stored with the panel itself.
func TestRegressionProvisionPanelTrialCaps(t *testing.T) {
	h := newShopHarness(t)
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	order := &salesBotOrder{ID: "tp1", Kind: "panel_trial", TelegramUserID: 222,
		Price: 0, Status: "pending", CreatedAt: rt.now}
	reseller, password, err := rt.provisionPanel(order, true)
	if err != nil {
		t.Fatal(err)
	}
	if reseller == nil || password == "" {
		t.Fatal("trial panel not provisioned with password")
	}
	stored, err := h.ws.db.GetReseller(reseller.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.MaxUsers <= 0 || stored.ExpiresAt <= rt.now {
		t.Fatalf("trial caps not stored: max=%d exp=%d", stored.MaxUsers, stored.ExpiresAt)
	}
	// Retry returns the same panel (no duplicate) and no password.
	again, pw2, err := rt.provisionPanel(order, true)
	if err != nil || again.ID != reseller.ID || pw2 != "" {
		t.Fatalf("retry = %v pw=%q err=%v", again, pw2, err)
	}
	_ = strconv.Itoa
}
