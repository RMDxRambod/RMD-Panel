package web

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 10 item 1: a deferred PAYG batch is all-or-nothing. The
// suspension flip must not persist the deducted balance / advanced
// clock ahead of the usage ledger; a failed batch flush leaves the
// stored wallet untouched so the period re-bills exactly once.
func TestRound10PaygBatchAllOrNothing(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "payg-batch", database.NodeModeOwn, database.BillingPayg, 0)
	// 70 Toman = exactly one hour of the fixed fee (zero users).
	if _, _, err := ws.creditResellerWallet(r.ID, 70, "test", "ord-batch", now, ""); err != nil {
		t.Fatal(err)
	}
	wallet, _ := ws.db.GetResellerWallet(r.ID)
	wallet.LastBilledAt = now - 3600
	if err := ws.db.SaveResellerWallet(*wallet); err != nil {
		t.Fatal(err)
	}

	paygMu.Lock()
	pre, err := ws.loadPaygPreload()
	if err != nil {
		paygMu.Unlock()
		t.Fatal(err)
	}
	pre.deferWrites = true
	billed, err := ws.billResellerWalletPre(r.ID, now, pre)
	if err != nil {
		paygMu.Unlock()
		t.Fatal(err)
	}
	if billed.BalanceMicro != 0 || !billed.Suspended {
		paygMu.Unlock()
		t.Fatalf("in-memory billed wallet = %+v, want drained+suspended", billed)
	}
	// Nothing durable yet: balance, clock and flag are pre-sweep.
	stored, _ := ws.db.GetResellerWallet(r.ID)
	if stored.BalanceMicro != 70*paygMicro || stored.LastBilledAt != now-3600 || stored.Suspended {
		paygMu.Unlock()
		t.Fatalf("stored wallet moved before batch flush: %+v", stored)
	}
	if len(pre.pending) != 1 || pre.pending[0].Ledger == nil ||
		pre.pending[0].Ledger.AmountMicro != -70*paygMicro ||
		pre.pending[0].Wallet.BalanceMicro != 0 || !pre.pending[0].Wallet.Suspended {
		paygMu.Unlock()
		t.Fatalf("pending batch = %+v, want one drained+suspended wallet with usage ledger", pre.pending)
	}
	if !pre.flipPending {
		paygMu.Unlock()
		t.Fatal("flipPending not marked for post-flush bump")
	}
	// A failed flush changes nothing durable.
	pre.pending[0].Ledger.ResellerID = "someone-else"
	if err := ws.db.SaveWalletsWithTx(pre.pending); err == nil {
		paygMu.Unlock()
		t.Fatal("corrupt batch unexpectedly saved")
	}
	stored, _ = ws.db.GetResellerWallet(r.ID)
	if stored.BalanceMicro != 70*paygMicro || stored.LastBilledAt != now-3600 || stored.Suspended {
		paygMu.Unlock()
		t.Fatalf("failed batch left a charge without ledger: %+v", stored)
	}
	// The intact batch flushes wallet+ledger together.
	pre.pending[0].Ledger.ResellerID = r.ID
	if err := ws.db.SaveWalletsWithTx(pre.pending); err != nil {
		paygMu.Unlock()
		t.Fatal(err)
	}
	paygMu.Unlock()
	stored, _ = ws.db.GetResellerWallet(r.ID)
	if stored.BalanceMicro != 0 || stored.LastBilledAt != now || !stored.Suspended {
		t.Fatalf("stored wallet after flush = %+v", stored)
	}
	txs, _ := ws.db.ListResellerWalletTx(r.ID)
	foundUsage := false
	for _, tx := range txs {
		if tx.Kind == "usage" && tx.AmountMicro == -70*paygMicro {
			foundUsage = true
		}
	}
	if !foundUsage {
		t.Fatalf("usage ledger missing after flush: %+v", txs)
	}
}

// Round 10 item 2: a paid order stranded in provisioning is
// recovered by the sweep; fresh or unpaid provisioning orders are
// left alone.
func TestRound10ProvisioningRecoverySweep(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		st.Users["222"] = &salesBotUser{ID: 222, Lang: "en"}
		st.Orders["stuck1"] = &salesBotOrder{
			ID: "stuck1", Kind: "new", TelegramUserID: 222, PlanID: "gaming-30",
			Profile: "gaming", Price: 150000, Days: 30, QuotaGB: 50,
			Status: "provisioning", Paid: true, PaidAt: now - 3600,
			PayMethod: "online", GatewayID: "zarinpal", GatewayTxID: "tx-stuck",
			CreatedAt: now - 3600, UpdatedAt: now - 3600,
		}
		st.Orders["fresh1"] = &salesBotOrder{
			ID: "fresh1", Kind: "new", TelegramUserID: 222, PlanID: "gaming-30",
			Profile: "gaming", Price: 150000, Days: 30, QuotaGB: 50,
			Status: "provisioning", Paid: true, CreatedAt: now, UpdatedAt: now,
		}
		st.Orders["unpaid1"] = &salesBotOrder{
			ID: "unpaid1", Kind: "new", TelegramUserID: 222, PlanID: "gaming-30",
			Profile: "gaming", Price: 150000, Days: 30, QuotaGB: 50,
			Status: "provisioning", Paid: false,
			CreatedAt: now - 3600, UpdatedAt: now - 3600,
		}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if got := rt.recoverStuckProvisioning(); got != 1 {
		t.Fatalf("recovered = %d, want 1", got)
	}
	st := h.ws.loadSalesBotState()
	if o := st.Orders["stuck1"]; o.Status != "approved" || o.PanelClientID == "" {
		t.Fatalf("stuck order after sweep = %+v, want approved with client", o)
	}
	if _, ok := st.Subscriptions[st.Orders["stuck1"].PanelClientID]; !ok {
		t.Fatal("recovered order has no subscription record")
	}
	if st.Orders["fresh1"].Status != "provisioning" {
		t.Fatal("fresh provisioning order was touched")
	}
	if st.Orders["unpaid1"].Status != "provisioning" {
		t.Fatal("unpaid provisioning order was touched")
	}
	// Exactly one client was provisioned, and a second sweep is a no-op.
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 1 {
		t.Fatalf("clients = %d, want 1", len(clients))
	}
	rt = h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if got := rt.recoverStuckProvisioning(); got != 0 {
		t.Fatalf("second sweep recovered %d, want 0", got)
	}
}

// Round 10 item 3: broadcast drains small per-scope batches, and
// one round serves several scopes instead of one scope's whole
// 25-batch head-of-line blocking the rest.
func TestRound10BroadcastPerScopeBatches(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		for i := 0; i < 12; i++ {
			st.BroadcastQueue = append(st.BroadcastQueue, salesBroadcastRetry{
				ID: fmt.Sprintf("m%d", i), ChatID: int64(1000 + i),
				Text: "hi", NextAt: now - 10,
			})
		}
	})
	// A reseller scope with its own queue and bot token.
	r := mtCreateReseller(t, h.ws, "bc-r", database.NodeModeOwn, database.BillingLegacy, 0)
	r.BotEnabled = true
	r.BotToken = "reseller-token"
	if err := h.ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	rst := h.ws.loadSalesBotStateForScope(r.ID)
	for i := 0; i < 3; i++ {
		rst.BroadcastQueue = append(rst.BroadcastQueue, salesBroadcastRetry{
			ID: fmt.Sprintf("r%d", i), ChatID: int64(2000 + i),
			Text: "hi", NextAt: now - 10,
		})
	}
	if err := h.ws.saveSalesBotStateForScope(r.ID, rst); err != nil {
		t.Fatal(err)
	}
	h.ws.broadcastMu.Lock()
	h.ws.broadcastScopes = map[string]bool{"": true, r.ID: true}
	h.ws.broadcastMu.Unlock()
	h.fake.reset()
	if !h.ws.drainBroadcastRound() {
		t.Fatal("round claimed nothing")
	}
	masterSends := 0
	// Count by token: reseller token vs the master bot token.
	resellerSends := len(h.fake.find("sendMessage", "reseller-token"))
	h.fake.mu.Lock()
	for _, c := range h.fake.calls {
		if c.method == "sendMessage" && c.token != "reseller-token" {
			masterSends++
		}
	}
	h.fake.mu.Unlock()
	if masterSends != broadcastBatchSize {
		t.Fatalf("master sends in one round = %d, want batch %d", masterSends, broadcastBatchSize)
	}
	if resellerSends != 3 {
		t.Fatalf("reseller sends in same round = %d, want 3 (not blocked behind master)", resellerSends)
	}
	if left := len(h.ws.loadSalesBotState().BroadcastQueue); left != 12-broadcastBatchSize {
		t.Fatalf("master queue left = %d, want %d", left, 12-broadcastBatchSize)
	}
}

// Round 10 item 4: the idempotency cap evicts cheap records
// first and never a fresh financial record inside its window.
func TestRound10IdemPruneProtectsFinancial(t *testing.T) {
	now := time.Now().Unix()
	st := &salesBotState{MiniAppIdem: map[string]miniAppIdemRecord{}}
	for i := 0; i < miniAppIdemCap; i++ {
		st.MiniAppIdem[fmt.Sprintf("cheap%d", i)] = miniAppIdemRecord{
			UserID: 1, Action: "ticket_reply", At: now - 7200,
		}
	}
	for i := 0; i < 5; i++ {
		st.MiniAppIdem[fmt.Sprintf("finfresh%d", i)] = miniAppIdemRecord{
			UserID: 2, Action: "buy", Financial: true, At: now - 60,
		}
		st.MiniAppIdem[fmt.Sprintf("finold%d", i)] = miniAppIdemRecord{
			UserID: 2, Action: "buy", Financial: true, At: now - 7200,
		}
	}
	pruneSalesBotState(st, now)
	if len(st.MiniAppIdem) != miniAppIdemCap {
		t.Fatalf("pruned size = %d, want cap %d", len(st.MiniAppIdem), miniAppIdemCap)
	}
	for i := 0; i < 5; i++ {
		if _, ok := st.MiniAppIdem[fmt.Sprintf("finfresh%d", i)]; !ok {
			t.Fatalf("fresh financial record %d evicted by cap", i)
		}
		if _, ok := st.MiniAppIdem[fmt.Sprintf("finold%d", i)]; !ok {
			t.Fatalf("financial record %d evicted while cheap records remained", i)
		}
	}
	// All-fresh-financial overflow: cap yields, records stay.
	st2 := &salesBotState{MiniAppIdem: map[string]miniAppIdemRecord{}}
	for i := 0; i < miniAppIdemCap+5; i++ {
		st2.MiniAppIdem[fmt.Sprintf("fin%d", i)] = miniAppIdemRecord{
			UserID: 3, Action: "topup", Financial: true, At: now - 60,
		}
	}
	st2.MiniAppIdem["cheapx"] = miniAppIdemRecord{UserID: 3, Action: "accept_rules", At: now - 60}
	pruneSalesBotState(st2, now)
	if _, ok := st2.MiniAppIdem["cheapx"]; ok {
		t.Fatal("cheap record survived while over cap")
	}
	if len(st2.MiniAppIdem) != miniAppIdemCap+5 {
		t.Fatalf("fresh financial records evicted: size = %d, want %d", len(st2.MiniAppIdem), miniAppIdemCap+5)
	}
}

// Round 10 item 5: Tronado/AtlasPay/Residesh/TonPay/BluPal verify
// at host strictness, and one gateway tx settles one order only.
func TestRound10GatewayVerifyStrict(t *testing.T) {
	ctx := context.Background()

	// Tronado: status AND paid flag, user-paid must cover.
	tronDef, tronCfg := gwTestCfg("tronado", map[string]string{
		"api_key": "k", "wallet_address": "TWallet", "ipn_secret": "ipn"})
	tronVerify := func(raw string) bool {
		headers := http.Header{"X-Tronado-Sig": {gwHMACHex(sha512.New, "ipn", []byte(raw))}}
		ok, _ := gwTestVerify(tronDef, tronCfg, "ord1", paramsFromJSON(t, raw), []byte(raw), headers, "")
		return ok
	}
	if !tronVerify(`{"PaymentId":"ord1","OrderStatusID":30,"IsPaid":true,"UserPaidTomanAmount":150000,"TomanAmountWithoutWage":142500}`) {
		t.Error("tronado valid verify rejected")
	}
	if tronVerify(`{"PaymentId":"ord1","OrderStatusID":30,"IsPaid":false,"UserPaidTomanAmount":150000,"TomanAmountWithoutWage":142500}`) {
		t.Error("tronado accepted status without paid flag")
	}
	if tronVerify(`{"PaymentId":"ord1","OrderStatusID":20,"IsPaid":true,"UserPaidTomanAmount":150000,"TomanAmountWithoutWage":142500}`) {
		t.Error("tronado accepted paid flag without paid status")
	}
	if tronVerify(`{"PaymentId":"ord1","OrderStatusID":30,"IsPaid":true,"UserPaidTomanAmount":100000,"TomanAmountWithoutWage":150000}`) {
		t.Error("tronado accepted short user payment on wage-side figure")
	}

	// AtlasPay: every host-required field is mandatory.
	atlasDef, atlasCfg := gwTestCfg("atlaspay", map[string]string{"api_key": "k"})
	atlasData := map[string]any{}
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		return 200, atlasData, nil
	})
	atlasValid := func() map[string]any {
		return map[string]any{
			"status": "confirmed", "paid": true, "merchantOrderRef": "ord1",
			"baseAmountToman": float64(150000), "totalAmountToman": float64(151000),
			"actualReceivedAmountToman": float64(151000),
		}
	}
	atlasData = atlasValid()
	if ok, _ := gwTestVerify(atlasDef, atlasCfg, "ao1:151000", nil, nil, nil, ""); !ok {
		t.Error("atlaspay valid verify rejected")
	}
	if ok, _ := gwTestVerify(atlasDef, atlasCfg, "ao1", nil, nil, nil, ""); ok {
		t.Error("atlaspay accepted ref without expected total")
	}
	for name, mutate := range map[string]func(map[string]any){
		"paid missing":     func(m map[string]any) { delete(m, "paid") },
		"paid string":      func(m map[string]any) { m["paid"] = "true" },
		"merchant missing": func(m map[string]any) { delete(m, "merchantOrderRef") },
		"base missing":     func(m map[string]any) { delete(m, "baseAmountToman") },
		"total missing":    func(m map[string]any) { delete(m, "totalAmountToman") },
		"received missing": func(m map[string]any) { delete(m, "actualReceivedAmountToman") },
		"orderId mismatch": func(m map[string]any) { m["orderId"] = "other" },
	} {
		atlasData = atlasValid()
		mutate(atlasData)
		if ok, _ := gwTestVerify(atlasDef, atlasCfg, "ao1:151000", nil, nil, nil, ""); ok {
			t.Errorf("atlaspay accepted %s", name)
		}
	}
	atlasData = atlasValid()
	if ok, _ := gwTestVerify(atlasDef, atlasCfg, "ao1:151000",
		map[string]any{"orderId": "other"}, nil, nil, ""); ok {
		t.Error("atlaspay accepted callback orderId mismatch")
	}

	// Residesh: signed body mandatory, exact amount, ref echo.
	resDef, resCfg := gwTestCfg("residesh", map[string]string{
		"base_url": "https://pay.example.org", "api_key": "k"})
	resData := map[string]any{"status": "paid", "ref": "ord1", "amount_toman": float64(150000)}
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		return 200, resData, nil
	})
	if ok, _ := gwTestVerify(resDef, resCfg, "ro1",
		map[string]any{"event": "order.paid", "order_id": "ro1", "ref": "ord1"}, nil, nil, ""); !ok {
		t.Error("residesh valid verify rejected")
	}
	raw := []byte(`{"event":"order.paid","order_id":"ro1","ref":"ord1"}`)
	if ok, _ := gwTestVerify(resDef, resCfg, "ro1", paramsFromJSON(t, string(raw)), raw, nil, ""); ok {
		t.Error("residesh accepted unsigned webhook body")
	}
	good := http.Header{"X-Residesh-Signature": {gwHMACHex(sha256.New, "k", raw)}}
	if ok, _ := gwTestVerify(resDef, resCfg, "ro1", paramsFromJSON(t, string(raw)), raw, good, ""); !ok {
		t.Error("residesh signed verify rejected")
	}
	resData = map[string]any{"status": "paid", "amount_toman": float64(150000)}
	if ok, _ := gwTestVerify(resDef, resCfg, "ro1", nil, nil, nil, ""); ok {
		t.Error("residesh accepted inquiry without ref echo")
	}
	resData = map[string]any{"status": "paid", "ref": "ord1", "amount_toman": float64(150001)}
	if ok, _ := gwTestVerify(resDef, resCfg, "ro1", nil, nil, nil, ""); ok {
		t.Error("residesh accepted non-exact amount")
	}
	if ok, _ := gwTestVerify(resDef, resCfg, "",
		map[string]any{"order_id": "ro1"}, nil, nil, ""); ok {
		t.Error("residesh accepted callback-supplied gateway order")
	}

	// TonPay / BluPal: stored ref only, positive final_amount.
	tonDef, tonCfg := gwTestCfg("tonpay", map[string]string{"api_key": "k"})
	tonData := map[string]any{
		"order_id": "ord1", "paid": true, "status": "completed",
		"request_amount": float64(150000), "final_amount": float64(150000),
	}
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		return 200, tonData, nil
	})
	tonOrder := &salesBotOrder{ID: "ord1", GatewayRef: "42", Price: 150000}
	if ok, _ := gatewayVerify(ctx, tonDef, tonCfg, 150000, tonOrder, nil, nil, nil, ""); !ok {
		t.Error("tonpay valid verify rejected")
	}
	noRef := &salesBotOrder{ID: "ord1", Price: 150000}
	if ok, _ := gatewayVerify(ctx, tonDef, tonCfg, 150000, noRef,
		map[string]any{"invoice_id": "42"}, nil, nil, ""); ok {
		t.Error("tonpay accepted callback-supplied invoice id")
	}
	tonData["final_amount"] = float64(0)
	if ok, _ := gatewayVerify(ctx, tonDef, tonCfg, 150000, tonOrder, nil, nil, nil, ""); ok {
		t.Error("tonpay accepted zero final_amount")
	}
	tonData["final_amount"] = float64(150000)
	tonData["invoice_id"] = "99"
	if ok, _ := gatewayVerify(ctx, tonDef, tonCfg, 150000, tonOrder, nil, nil, nil, ""); ok {
		t.Error("tonpay accepted invoice_id mismatch in inquiry")
	}

	bluDef, bluCfg := gwTestCfg("blupal", map[string]string{"api_key": "k"})
	bluData := map[string]any{
		"success": true, "invoice_id": "inv1", "status": "PAID",
		"amount": float64(1500000), "final_amount": float64(1500000),
	}
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		return 200, bluData, nil
	})
	bluOrder := &salesBotOrder{ID: "ord1", GatewayRef: "inv1", Price: 150000}
	if ok, _ := gatewayVerify(ctx, bluDef, bluCfg, 150000, bluOrder, nil, nil, nil, ""); !ok {
		t.Error("blupal valid verify rejected")
	}
	if ok, _ := gatewayVerify(ctx, bluDef, bluCfg, 150000, bluOrder,
		map[string]any{"invoice_id": "other"}, nil, nil, ""); ok {
		t.Error("blupal accepted callback invoice mismatch")
	}
	bluData["final_amount"] = "0"
	if ok, _ := gatewayVerify(ctx, bluDef, bluCfg, 150000, bluOrder, nil, nil, nil, ""); ok {
		t.Error("blupal accepted zero final_amount")
	}
}

// Round 10 item 5 (uniqueness): one gateway tx settles one order;
// a provisioning order finishes only with its own tx.
func TestRound10GatewayTxUniqueness(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		st.Users["222"] = &salesBotUser{ID: 222, Lang: "en"}
		st.Orders["ordA"] = &salesBotOrder{
			ID: "ordA", Kind: "new", TelegramUserID: 222, Status: "approved",
			Paid: true, GatewayTxID: "tx1", CreatedAt: now, UpdatedAt: now,
		}
		st.Orders["ordB"] = &salesBotOrder{
			ID: "ordB", Kind: "new", TelegramUserID: 222, PlanID: "gaming-30",
			Profile: "gaming", Price: 150000, Days: 30, QuotaGB: 50,
			Status: "awaiting_payment", CreatedAt: now, UpdatedAt: now,
		}
		st.Orders["ordC"] = &salesBotOrder{
			ID: "ordC", Kind: "new", TelegramUserID: 222, PlanID: "gaming-30",
			Profile: "gaming", Price: 150000, Days: 30, QuotaGB: 50,
			Status: "provisioning", Paid: true, GatewayTxID: "tx2",
			CreatedAt: now - 3600, UpdatedAt: now - 3600,
		}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if err := rt.completeOnlineOrder(rt.state.Orders["ordB"], "tx1"); err == nil {
		t.Fatal("same tx settled a second order")
	}
	if rt.state.Orders["ordB"].Paid || rt.state.Orders["ordB"].Status == "approved" {
		t.Fatal("second order mutated by duplicate tx")
	}
	if err := rt.completeOnlineOrder(rt.state.Orders["ordB"], ""); err == nil {
		t.Fatal("empty tx settled an order")
	}
	if err := rt.completeOnlineOrder(rt.state.Orders["ordC"], "tx3"); err == nil {
		t.Fatal("provisioning order finished with a different tx")
	}
	if err := rt.completeOnlineOrder(rt.state.Orders["ordC"], "tx2"); err != nil {
		t.Fatalf("provisioning order with its own tx: %v", err)
	}
	if rt.state.Orders["ordC"].Status != "approved" {
		t.Fatalf("ordC status = %q, want approved", rt.state.Orders["ordC"].Status)
	}
}

// Round 10 item 6: public-API ticket text/count caps.
func TestRound10PublicTicketCaps(t *testing.T) {
	h := newShopHarness(t)
	handler := h.ws.buildAdminHandler()
	long := strings.Repeat("x", pubTicketTextMaxRunes+1)
	w := pubReq(t, handler, "POST", "/api/v2/tickets",
		fmt.Sprintf(`{"telegram_user_id":424242,"text":%q}`, long), pubMasterKey, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversize ticket text = %d %s, want 400", w.Code, w.Body.String())
	}
	w = pubReq(t, handler, "POST", "/api/v2/tickets",
		`{"telegram_user_id":424242,"text":"help"}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("ticket create = %d %s", w.Code, w.Body.String())
	}
	ticketID := fmt.Sprint(int64(pubData(t, w)["id"].(float64)))
	w = pubReq(t, handler, "POST", "/api/v1/tickets/"+ticketID+"/reply",
		fmt.Sprintf(`{"text":%q}`, long), pubMasterKey, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversize reply text = %d, want 400", w.Code)
	}
	// Message-count cap.
	st := h.ws.loadSalesBotState()
	tk := st.Tickets[ticketID]
	for len(tk.Messages) < pubTicketMessagesMax {
		tk.Messages = append(tk.Messages, salesTicketMsg{From: "buyer", Text: "x", At: 1})
	}
	// Open-ticket cap for another user.
	for i := 0; i < pubTicketOpenPerUserMax; i++ {
		id := fmt.Sprintf("9%03d", i)
		st.Tickets[id] = &salesTicket{
			ID: int64(9000 + i), TelegramUserID: 999, Status: "open",
			Messages: []salesTicketMsg{{From: "buyer", Text: "x", At: 1}},
		}
	}
	h.ws.saveSalesBotState(st)
	w = pubReq(t, handler, "POST", "/api/v1/tickets/"+ticketID+"/reply",
		`{"text":"one more"}`, pubMasterKey, nil)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("reply past message cap = %d %s, want 429", w.Code, w.Body.String())
	}
	w = pubReq(t, handler, "POST", "/api/v2/tickets",
		`{"telegram_user_id":999,"text":"help"}`, pubMasterKey, nil)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("create past open cap = %d %s, want 429", w.Code, w.Body.String())
	}
	// A normal reply still works and notifies the buyer.
	w = pubReq(t, handler, "POST", "/api/v2/tickets",
		`{"telegram_user_id":555,"text":"help"}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("ticket create 555 = %d %s", w.Code, w.Body.String())
	}
	id2 := fmt.Sprint(int64(pubData(t, w)["id"].(float64)))
	h.fake.reset()
	w = pubReq(t, handler, "POST", "/api/v1/tickets/"+id2+"/reply",
		`{"text":"done"}`, pubMasterKey, nil)
	if w.Code != http.StatusOK || pubData(t, w)["status"] != "answered" {
		t.Fatalf("ticket reply = %d %s", w.Code, w.Body.String())
	}
	if len(h.fake.sentTo(555)) == 0 {
		t.Fatal("buyer was not notified of the reply")
	}
}

// Round 10 item 7: the panel-trial label and the granted trial
// both read the configured duration.
func TestRound10PanelTrialLabelDynamic(t *testing.T) {
	h := newShopHarness(t)
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if rt.panelTrialDays() != 1 || !strings.Contains(rt.panelTrialLabel("en"), "1 day") {
		t.Fatalf("default trial = %d / %q, want 1 day", rt.panelTrialDays(), rt.panelTrialLabel("en"))
	}
	h.seed(func(st *salesBotState) { st.Shop.PanelTrialDays = intPtr84(3) })
	rt = h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if rt.panelTrialDays() != 3 {
		t.Fatalf("configured trial days = %d, want 3", rt.panelTrialDays())
	}
	if label := rt.panelTrialLabel("fa"); !strings.Contains(label, "3") || !strings.Contains(label, "روز") {
		t.Fatalf("fa trial label = %q, want the configured 3 days", label)
	}
	if label := rt.panelTrialLabel("en"); !strings.Contains(label, "3 days") {
		t.Fatalf("en trial label = %q, want 3 days", label)
	}
	// The granted trial matches the label.
	u := &salesBotUser{ID: 777, Lang: "en"}
	rt.state.Users["777"] = u
	before := time.Now().Unix()
	order, _, _, err := rt.createPanelOrder(u, "panel_trial", 0, "free", "", "")
	if err != nil {
		t.Fatalf("panel trial order: %v", err)
	}
	if order.Status != "approved" || order.PanelClientID == "" {
		t.Fatalf("trial order = %+v, want approved with panel", order)
	}
	wallet, err := h.ws.db.GetResellerWallet(order.PanelClientID)
	if err != nil {
		t.Fatal(err)
	}
	want := before + 3*24*3600
	if wallet.TrialEndsAt < want-120 || wallet.TrialEndsAt > want+120 {
		t.Fatalf("trial ends at %d, want ~%d (3 days)", wallet.TrialEndsAt, want)
	}
}
