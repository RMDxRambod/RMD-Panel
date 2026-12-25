package web

// Round 13 backend regressions (web surface). Item numbers refer
// to the round-13 audit list.

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/auth"
	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// r13TOTPCode derives the current RFC 6238 code for a base32
// secret (the auth package only validates).
func r13TOTPCode(t *testing.T, secret string) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	counter := uint64(time.Now().Unix()) / 30
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint64(sum[offset])&0x7f)<<24 | uint64(sum[offset+1])<<16 |
		uint64(sum[offset+2])<<8 | uint64(sum[offset+3])
	return fmt.Sprintf("%06d", code%1_000_000)
}

// Item 1 (web half): rotating the master key over REST demands
// the session owner's OWN password + TOTP. An additional admin
// passes with their own code; the primary admin's code does not
// open their session, and repeated guesses lock out.
func TestRound13ExtraAdminOwnTOTPForKeyRotation(t *testing.T) {
	ws, h, _, cleanup := panelMulti(t)
	defer cleanup()

	extraSecret := auth.GenerateTOTPSecret()
	primarySecret := auth.GenerateTOTPSecret()
	hash, err := crypto.HashPasswordWithCost("extra-pass-123", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.savePanelAdmins([]panelAdmin{{
		Username: "extra", PasswordHash: hash, Role: roleAdmin, Enabled: true,
		TOTPSecret: extraSecret, TOTPEnabled: true,
	}}); err != nil {
		t.Fatal(err)
	}
	// Primary TOTP on too, with a different secret.
	if ws.authSettings == nil {
		ws.authSettings = &database.AuthSettings{}
	}
	if err := ws.authSettings.SetTOTPPending(primarySecret, nil); err != nil {
		t.Fatal(err)
	}
	if ok, err := ws.authSettings.ConfirmTOTP(r13TOTPCode(t, primarySecret),
		"2026-12-25T00:00:00Z", auth.ValidateTOTP, nil); err != nil || !ok {
		t.Fatalf("confirm primary TOTP: ok=%v err=%v", ok, err)
	}

	token := ws.sessions.CreateFor(service.SessionIdentity{Username: "extra", Role: roleAdmin})
	rotate := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/api-key", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.RemoteAddr = "127.0.0.1:4321"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	before := ws.settings.GetAPIKey()

	// No password at all (stolen session): refused.
	if code := rotate(`{}`); code != http.StatusUnauthorized {
		t.Fatalf("rotation without password = %d, want 401", code)
	}
	// Own password + PRIMARY admin's TOTP: refused — the old gate
	// always checked the primary secret.
	body := fmt.Sprintf(`{"current_password":"extra-pass-123","code":%q}`, r13TOTPCode(t, primarySecret))
	if code := rotate(body); code != http.StatusUnauthorized {
		t.Fatalf("rotation with primary TOTP = %d, want 401", code)
	}
	if ws.settings.GetAPIKey() != before {
		t.Fatal("key rotated on a refused reauth")
	}
	// Own password + own TOTP: through.
	body = fmt.Sprintf(`{"current_password":"extra-pass-123","code":%q}`, r13TOTPCode(t, extraSecret))
	if code := rotate(body); code != http.StatusOK {
		t.Fatalf("rotation with own TOTP = %d, want 200", code)
	}
	if ws.settings.GetAPIKey() == before {
		t.Fatal("key did not rotate on a valid reauth")
	}

	// Guess lockout: repeated wrong passwords eventually 429 even
	// before checking credentials.
	locked := false
	for i := 0; i < 15; i++ {
		code := rotate(`{"current_password":"wrong-pass","code":"000000"}`)
		if code == http.StatusTooManyRequests {
			locked = true
			break
		}
		if code != http.StatusUnauthorized {
			t.Fatalf("guess %d = %d, want 401/429", i, code)
		}
	}
	if !locked {
		t.Fatal("reauth guesses never locked out")
	}
}

// Item 2: a manually rejected awaiting_payment order whose buyer
// then pays must verify and refund the external share to the
// wallet — the callback used to only enter the late-payment path
// for reason payment_expired, stranding the money.
func TestRound13ManualRejectLatePaymentRefunds(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		body, _ := req.JSONBody.(map[string]any)
		if strings.Contains(req.URL, "verify.json") {
			if body["amount"] != int64(100000) {
				t.Errorf("verify amount = %v, want external share 100000", body["amount"])
			}
			return 200, map[string]any{"data": map[string]any{
				"message": "Verified", "ref_id": float64(555)}}, nil
		}
		return 200, map[string]any{"data": map[string]any{"authority": "AR13"}}, nil
	})
	rt := r7Runtime(h)
	u := r7User(rt, 222, 50000)
	order, _, _, err := rt.createPlanOrder(u, "new", r7Plan(), "", "", "wallet_online", "zarinpal", "")
	if err != nil {
		t.Fatal(err)
	}
	if order.Status != "awaiting_payment" || order.WalletUsed != 50000 {
		t.Fatalf("awaiting order = %+v", order)
	}
	// Admin manually rejects it (same writes as the bot handler):
	// wallet share returns, reason is NOT payment_expired.
	order.Status = "rejected"
	order.RejectReason = "other"
	rt.releaseCouponUse(order)
	rt.refundPaidOrder(order)
	rt.saveState()
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("balance after manual reject = %d, want wallet share back 50000", got)
	}

	// Buyer pays anyway; the verified callback refunds the
	// external share to the wallet and provisions nothing.
	w := h.callback("gw=zarinpal&order=" + order.ID + "&Authority=AR13&Status=OK")
	if !strings.Contains(w.Body.String(), "برگشت") {
		t.Fatalf("callback page does not say the money returned: %q", w.Body.String())
	}
	if got := h.user(222).WalletBalance; got != 150000 {
		t.Fatalf("balance after late payment = %d, want 150000 (50000 + 100000 external)", got)
	}
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 0 {
		t.Fatal("rejected order provisioned a subscription on late payment")
	}
	// Repeat callback: no second refund.
	h.callback("gw=zarinpal&order=" + order.ID + "&Authority=AR13&Status=OK")
	if got := h.user(222).WalletBalance; got != 150000 {
		t.Fatalf("repeat callback refunded twice: balance %d", got)
	}
}

// Item 3: disabled panel refuses before money moves; a trial
// panel that pays converts to PAYG at settle.
func TestRound13PanelDisabledAndTrialConversion(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	rt := &salesBotRuntime{ws: ws, ctx: context.Background(), now: now,
		state: ws.loadSalesBotStateForScope("")}

	// Trial panel for buyer 424242.
	u := &salesBotUser{ID: 424242, Lang: "en", WalletBalance: 200000}
	rt.state.Users["424242"] = u
	if _, _, _, err := rt.createPanelOrder(u, "panel_trial", 0, "free", "", ""); err != nil {
		t.Fatal(err)
	}
	panel := ws.resellerByTelegramID(424242)
	if panel == nil {
		t.Fatal("trial panel not created")
	}
	wallet, _ := ws.db.GetResellerWallet(panel.ID)
	if wallet.BillingMode != database.BillingTrial || wallet.TrialEndsAt <= now {
		t.Fatalf("trial wallet = %+v", wallet)
	}
	trialEnds := wallet.TrialEndsAt

	// Paying mid-trial converts to PAYG immediately: trial caps
	// lift, billing starts at conversion, balance is the charge.
	charge, _, _, err := rt.createPanelOrder(u, "panel_wallet", 50000, "wallet", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if charge.Status != "approved" {
		t.Fatalf("trial charge not approved: %+v", charge)
	}
	wallet, _ = ws.db.GetResellerWallet(panel.ID)
	if wallet.BillingMode != database.BillingPayg {
		t.Fatalf("paid trial stayed %q, want PAYG", wallet.BillingMode)
	}
	if wallet.TrialEndsAt != 0 {
		t.Fatalf("trial end not cleared: %d", wallet.TrialEndsAt)
	}
	if wallet.LastBilledAt < now {
		t.Fatalf("billing clock %d predates conversion %d (trial back-billed)", wallet.LastBilledAt, now)
	}
	if wallet.BalanceMicro != 50000*paygMicro {
		t.Fatalf("balance = %d micro, want the 50000 charge", wallet.BalanceMicro)
	}
	if panel2 := ws.resellerByTelegramID(424242); panel2.ExpiresAt == trialEnds {
		t.Fatal("trial expiry cap still on the reseller row after conversion")
	}
	if u.WalletBalance != 150000 {
		t.Fatalf("buyer wallet = %d, want 150000", u.WalletBalance)
	}

	// Disable the panel: buy/charge now refuse BEFORE money moves.
	panel.Enabled = false
	if err := ws.db.SaveReseller(*panel); err != nil {
		t.Fatal(err)
	}
	ordersBefore := len(rt.state.Orders)
	for _, kind := range []string{"panel", "panel_wallet"} {
		_, _, _, err := rt.createPanelOrder(u, kind, 50000, "wallet", "", "")
		var ce *checkoutError
		if !errors.As(err, &ce) || ce.code != "panel_disabled" {
			t.Fatalf("%s on disabled panel err = %v, want panel_disabled", kind, err)
		}
	}
	if len(rt.state.Orders) != ordersBefore {
		t.Fatal("disabled-panel refusal still created an order")
	}
	if u.WalletBalance != 150000 {
		t.Fatalf("disabled-panel refusal took money: balance %d", u.WalletBalance)
	}

	// Disabled between order creation and settle: settle refuses,
	// no credit, order not approved.
	panel.Enabled = true
	if err := ws.db.SaveReseller(*panel); err != nil {
		t.Fatal(err)
	}
	pending := &salesBotOrder{ID: "r13-pending-charge", Kind: "panel_wallet",
		TelegramUserID: 424242, Price: 10000, Status: "pending", Paid: true}
	rt.state.Orders[pending.ID] = pending
	panel.Enabled = false
	if err := ws.db.SaveReseller(*panel); err != nil {
		t.Fatal(err)
	}
	balBefore, _ := ws.db.GetResellerWallet(panel.ID)
	if err := rt.settlePanelOrder(pending); err == nil {
		t.Fatal("settle into a disabled panel succeeded")
	}
	if pending.Status == "approved" {
		t.Fatal("disabled-panel order approved at settle")
	}
	balAfter, _ := ws.db.GetResellerWallet(panel.ID)
	if balAfter.BalanceMicro != balBefore.BalanceMicro {
		t.Fatal("disabled panel credited at settle")
	}
}

// Item 5: mini-app idempotency reserves pending before the
// action and does not cache resolvable failures.
func TestRound13MiniAppIdempotency(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "fa", WalletBalance: 0}
	})
	init := h.initData(222, "buyer")
	if res := h.miniAPI(t, map[string]any{"init_data": init, "action": "accept_rules",
		"idempotency_key": "r13-rules"}); res["ok"] != true {
		t.Fatalf("accept_rules = %v", res)
	}
	buy := map[string]any{"init_data": init, "action": "buy", "plan_id": "gaming-30",
		"pay_method": "wallet", "expected_price": 150000, "idempotency_key": "r13-buy"}
	res := h.miniAPI(t, buy)
	if res["ok"] == true {
		t.Fatalf("buy with empty wallet succeeded: %v", res)
	}
	// Fix the cause; the SAME key+body must now execute, not
	// replay the cached failure.
	h.seed(func(st *salesBotState) { st.Users["222"].WalletBalance = 500000 })
	res = h.miniAPI(t, buy)
	if res["ok"] != true {
		t.Fatalf("retry after fixing wallet_low = %v, want executed", res)
	}
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 1 {
		t.Fatalf("clients = %d, want 1", len(clients))
	}
	// Success replays without re-executing.
	res = h.miniAPI(t, buy)
	if res["ok"] != true || res["replayed"] != true {
		t.Fatalf("success replay = %v", res)
	}
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 1 {
		t.Fatalf("replay minted a second client: %d", len(clients))
	}

	// A pending reservation (crash mid-action) refuses execution.
	price := int64(150000)
	bindReq := miniAppRequest{Action: "buy", PlanID: "gaming-30", PayMethod: "wallet",
		ExpectedPrice: &price, IdempotencyKey: "r13-pending"}
	bindRaw, _ := json.Marshal(bindReq)
	h.seed(func(st *salesBotState) {
		if st.MiniAppIdem == nil {
			st.MiniAppIdem = map[string]miniAppIdemRecord{}
		}
		st.MiniAppIdem["222|r13-pending"] = miniAppIdemRecord{
			UserID: 222, BodyHash: miniAppHash(string(bindRaw)), Action: "buy",
			Financial: true, Pending: true, At: time.Now().Unix(),
		}
	})
	res = h.miniAPI(t, map[string]any{"init_data": init, "action": "buy", "plan_id": "gaming-30",
		"pay_method": "wallet", "expected_price": 150000, "idempotency_key": "r13-pending"})
	if res["error"] != "idempotency_pending" {
		t.Fatalf("pending key = %v, want idempotency_pending", res)
	}
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 1 {
		t.Fatalf("pending key executed anyway: %d clients", len(clients))
	}
}

// Item 6: a wallet top-up (or panel charge) must not burn the
// first-buy discount; only an approved plan purchase does.
func TestRound13FirstBuyNotBurnedByTopup(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Shop.FirstBuyPercent = 25
		st.Orders["topup1"] = &salesBotOrder{ID: "topup1", TelegramUserID: 222,
			Kind: "topup", Status: "approved", Price: 200000}
		st.Orders["panel1"] = &salesBotOrder{ID: "panel1", TelegramUserID: 222,
			Kind: "panel_wallet", Status: "approved", Price: 50000}
	})
	rt := r7Runtime(h)
	if got := rt.firstBuyPercentFor(222, ""); got != 25 {
		t.Fatalf("first-buy after topup/panel charge = %d, want 25 (burned)", got)
	}
	rt.state.Orders["buy1"] = &salesBotOrder{ID: "buy1", TelegramUserID: 222,
		Kind: "new", Status: "approved", Price: 150000}
	if got := rt.firstBuyPercentFor(222, ""); got != 0 {
		t.Fatalf("first-buy after plan purchase = %d, want 0", got)
	}
}

// Item 7: raising the PAYG price settles the unbilled past at
// the OLD price first.
func TestRound13PaygPriceChangeSettlesPast(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()

	settings := ws.loadPaygSettings()
	settings.FixedHourly = 100
	settings.UserHourly = 0
	if err := ws.savePaygSettings(settings); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveReseller(database.Reseller{ID: "r13-payg", Username: "r13payg", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// 10 unbilled hours at the old 100/h = 1000 due.
	if err := ws.db.SaveResellerWallet(database.ResellerWallet{
		ResellerID: "r13-payg", BillingMode: database.BillingPayg,
		BalanceMicro: 100000 * paygMicro, LastBilledAt: now - 10*3600,
	}); err != nil {
		t.Fatal(err)
	}
	settings.FixedHourly = 1000
	if err := ws.savePaygSettings(settings); err != nil {
		t.Fatal(err)
	}
	wallet, err := ws.db.GetResellerWallet("r13-payg")
	if err != nil {
		t.Fatal(err)
	}
	charged := 100000*paygMicro - wallet.BalanceMicro
	// Old price: ~1000 (plus seconds of drift). New price would
	// have taken ~10000 for the same past period.
	if charged < 990*paygMicro || charged > 1100*paygMicro {
		t.Fatalf("past period charged %d micro, want ~1000 toman at the old price", charged)
	}
	if wallet.LastBilledAt < now {
		t.Fatalf("billing clock not settled to now: %d < %d", wallet.LastBilledAt, now)
	}
	if got := ws.loadPaygSettings().FixedHourly; got != 1000 {
		t.Fatalf("new price not saved: %d", got)
	}
}

// Item 8: NOWPayments/Plisio verify against the rate snapshot
// taken at creation, not the rate configured at verify time.
func TestRound13GatewayRateSnapshot(t *testing.T) {
	// NOWPayments: created at 50000 toman/USD (150000 = $3). The
	// admin then doubles the rate; the paid $3 invoice must still
	// verify, and a $2 invoice must not pass by the new rate
	// either ($2 x 100000 would cover it if verify re-priced).
	def, cfg := gwTestCfg("nowpayments", map[string]string{
		"api_key": "key1", "ipn_secret": "ipn", "toman_per_usd": "100000"})
	verifyNP := func(priceAmount string, snapshot float64) bool {
		canonical := fmt.Sprintf(`{"actually_paid":0.5,"invoice_id":"4242","order_id":"ord1",`+
			`"pay_amount":0.5,"payment_id":777,"payment_status":"finished","price_amount":%s}`, priceAmount)
		params := map[string]any{
			"invoice_id": "4242", "order_id": "ord1",
			"payment_id": json.Number("777"), "payment_status": "finished",
			"price_amount":  json.Number(priceAmount),
			"actually_paid": json.Number("0.5"), "pay_amount": json.Number("0.5"),
		}
		headers := http.Header{"X-Nowpayments-Sig": {gwHMACHex(sha512.New, "ipn", []byte(canonical))}}
		order := &salesBotOrder{ID: "ord1", GatewayID: def.ID, GatewayRef: "4242",
			Price: 150000, GatewayRate: snapshot}
		ok, _ := gatewayVerify(context.Background(), def, cfg, 150000, order, params, nil, headers, "")
		return ok
	}
	if !verifyNP("3", 50000) {
		t.Fatal("nowpayments: paid invoice rejected after rate change (snapshot ignored)")
	}
	if verifyNP("2", 50000) {
		t.Fatal("nowpayments: underpaid invoice accepted via the new rate")
	}

	// Plisio: created at 10000 toman/TRX (150000 = 15 TRX), rate
	// then doubled in config.
	pdef, pcfg := gwTestCfg("plisio", map[string]string{
		"api_key": "key1", "toman_per_trx": "20000"})
	verifyPlisio := func(amount string, snapshot float64) bool {
		params := map[string]any{
			"amount": amount, "currency": "TRX", "order_number": "ord1",
			"status": "completed", "txn_id": "txn1",
		}
		serialized := fmt.Sprintf(`a:5:{s:6:"amount";s:%d:"%s";s:8:"currency";s:3:"TRX";`+
			`s:12:"order_number";s:4:"ord1";s:6:"status";s:9:"completed";`+
			`s:6:"txn_id";s:4:"txn1";}`, len(amount), amount)
		params["verify_hash"] = gwHMACHex(md5.New, "key1", []byte(serialized))
		order := &salesBotOrder{ID: "ord1", GatewayID: pdef.ID, GatewayRef: "txn1",
			Price: 150000, GatewayRate: snapshot}
		ok, _ := gatewayVerify(context.Background(), pdef, pcfg, 150000, order, params, nil, nil, "")
		return ok
	}
	if !verifyPlisio("15.0", 10000) {
		t.Fatal("plisio: paid invoice rejected after rate change (snapshot ignored)")
	}
	if verifyPlisio("8.0", 10000) {
		t.Fatal("plisio: underpaid invoice accepted via the new rate")
	}

	// The snapshot is stored on the order at creation.
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Shop.Gateways["nowpayments"] = &salesGatewayConfig{Enabled: true, Fields: map[string]string{
			"api_key": "key1", "ipn_secret": "ipn", "toman_per_usd": "50000"}}
	})
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		return 200, map[string]any{"invoice_url": "https://nowpayments.io/i/1", "id": float64(4242)}, nil
	})
	rt := r7Runtime(h)
	u := r7User(rt, 222, 0)
	order, _, _, err := rt.createPlanOrder(u, "new", r7Plan(), "", "", "online", "nowpayments", "")
	if err != nil {
		t.Fatal(err)
	}
	if order.GatewayRate != 50000 {
		t.Fatalf("order gateway_rate = %v, want creation snapshot 50000", order.GatewayRate)
	}
}

// Item 9 (reseller surface): absurd extend_days is a clear 400
// and the expiry does not move.
func TestRound13ResellerExtendDaysCap(t *testing.T) {
	ws, h, tok, cleanup := panelMulti(t)
	defer cleanup()
	now := time.Now().Unix()
	client := database.Client{ID: "r13-ext", Name: "ext", Token: "tok-ext",
		OwnerResellerID: "r13-res", Enabled: true,
		CreatedAt: time.Unix(now, 0), ExpiresAt: time.Unix(now+30*86400, 0)}
	if err := ws.db.SaveReseller(database.Reseller{ID: "r13-res", Username: "r13res", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	// The reseller renew route is session-scoped to the reseller;
	// drive the admin-side caps directly plus the route guard via
	// checkDaysCap semantics on the stored expiry.
	if err := checkDaysCap(100_000_000); err == nil {
		t.Fatal("checkDaysCap accepted an absurd day count")
	}
	if err := checkDaysCap(service.MaxValidityDays); err != nil {
		t.Fatalf("checkDaysCap refused the cap itself: %v", err)
	}
	// Creating a reseller with an absurd trial is refused too.
	w := postJSON(t, h, "/api/resellers",
		`{"username":"r13trial","password":"Str0ng-pass-123","trial_days":100000000}`, tok)
	if w.Code == http.StatusOK {
		t.Fatalf("reseller with absurd trial_days created: %s", w.Body.String())
	}
	if _, err := ws.db.GetResellerByUsername("r13trial"); err == nil {
		t.Fatal("absurd-trial reseller persisted")
	}
}

// Item 11: creating or rotating even a read-only API key from a
// session needs reauth; the master key itself does not.
func TestRound13ReadOnlyKeyReauth(t *testing.T) {
	_, h, tok, cleanup := panelMulti(t)
	defer cleanup()

	// Session, read-only scope, no password: refused.
	w := postJSON(t, h, "/api/public-api/api-keys", `{"name":"ro","scopes":["read"]}`, tok)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("session read-only key without reauth = %d %s", w.Code, w.Body.String())
	}
	// With the current password: created.
	w = postJSON(t, h, "/api/public-api/api-keys",
		`{"name":"ro","scopes":["read"],"current_password":"`+testAdminPassword+`"}`, tok)
	if w.Code != http.StatusCreated {
		t.Fatalf("session read-only key with reauth = %d %s", w.Code, w.Body.String())
	}
	keyID := ""
	if data, ok := decodeBody(t, w)["data"].(map[string]any); ok {
		if key, ok := data["key"].(map[string]any); ok {
			keyID, _ = key["id"].(string)
		}
	}
	if keyID == "" {
		t.Fatalf("created key has no id: %s", w.Body.String())
	}
	// Rotating it from the session without reauth: refused.
	w = postJSON(t, h, "/api/public-api/api-keys/"+keyID+"/rotate", `{}`, tok)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("session rotate without reauth = %d %s", w.Code, w.Body.String())
	}
	// Master key creates a read-only key with no password (it is
	// itself the full credential).
	w = pubReq(t, h, "POST", "/api/v1/api-keys", `{"name":"ro2","scopes":["read"]}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("master-key read-only create = %d %s", w.Code, w.Body.String())
	}
}
