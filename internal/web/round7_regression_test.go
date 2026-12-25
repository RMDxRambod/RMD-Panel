package web

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/publicapi"
	"whiteprivatedns/internal/service"
)

// Round 7 regression tests.

func r7Runtime(h *shopHarness) *salesBotRuntime {
	return h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
}

func r7Plan() service.SalesPlan {
	return service.SalesPlan{ID: "gaming-30", ProfilePlan: "gaming", Days: 30,
		TrafficGB: 50, Price: 150000, Enabled: true}
}

func r7User(rt *salesBotRuntime, id int64, balance int64) *salesBotUser {
	u := rt.walletUser(id)
	u.Lang = "en"
	u.WalletBalance = balance
	return u
}

// Bug 1: campaign + first-buy apply to the CHARGE (wallet/online),
// not only to the displayed price; 100% campaign settles free.
func TestRound7QuoteChargeParity(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Shop.CampaignEnabled = true
		st.Shop.CampaignPercent = 20
		st.Shop.FirstBuyPercent = 10
		st.Coupons["SALE10"] = &salesCoupon{Code: "SALE10", Kind: "percent",
			Value: 10, Enabled: true}
	})
	rt := r7Runtime(h)
	u := r7User(rt, 222, 94500)
	// Display quote: 150000 -10% coupon = 135000; -(20+10)% = 94500.
	q, reason := rt.quotePlan(222, 150000, "SALE10")
	if reason != "" || q.Due != 94500 || !q.FirstBuyReserved {
		t.Fatalf("quote = %+v reason %q", q, reason)
	}
	if d := rt.sessionDiscount(salesBotSession{UserID: 222, CouponCode: "SALE10"}, 150000); d != q.Discount {
		t.Fatalf("session discount %d != quote discount %d", d, q.Discount)
	}
	order, _, _, err := rt.createPlanOrder(u, "new", r7Plan(), "", "SALE10", "wallet", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if order.Price != 94500 || order.DiscountAmount != 55500 || order.Status != "approved" {
		t.Fatalf("charged order = %+v", order)
	}
	if u.WalletBalance != 0 {
		t.Fatalf("balance = %d, want 0", u.WalletBalance)
	}

	// 100% campaign: displayed 0, charged 0 (free settle, no gateway).
	h2 := newShopHarness(t)
	h2.enableZarinpal()
	h2.seed(func(st *salesBotState) {
		st.Shop.CampaignEnabled = true
		st.Shop.CampaignPercent = 100
	})
	rt2 := r7Runtime(h2)
	u2 := r7User(rt2, 333, 0)
	order2, payURL, _, err := rt2.createPlanOrder(u2, "new", r7Plan(), "", "", "online", "zarinpal", "")
	if err != nil {
		t.Fatal(err)
	}
	if order2.Price != 0 || order2.Status != "approved" || payURL != "" {
		t.Fatalf("100%% campaign order = %+v payURL %q", order2, payURL)
	}
}

// Bug 3: only one pending card order holds the first-buy discount.
func TestRound7FirstBuyReservation(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) { st.Shop.FirstBuyPercent = 50 })
	rt := r7Runtime(h)
	u := r7User(rt, 222, 0)
	o1, _, _, err := rt.createPlanOrder(u, "new", r7Plan(), "", "", "card", "", "receipt 1")
	if err != nil {
		t.Fatal(err)
	}
	if o1.Price != 75000 || !o1.FirstBuyReserved {
		t.Fatalf("first pending = %+v", o1)
	}
	o2, _, _, err := rt.createPlanOrder(u, "new", r7Plan(), "", "", "card", "", "receipt 2")
	if err != nil {
		t.Fatal(err)
	}
	if o2.Price != 150000 || o2.FirstBuyReserved {
		t.Fatalf("second pending also got first-buy: %+v", o2)
	}
	// Rejecting the holder frees the slot for the next order.
	o1.Status = "rejected"
	rt.releaseCouponUse(o1)
	rt.saveState()
	o3, _, _, err := rt.createPlanOrder(u, "new", r7Plan(), "", "", "card", "", "receipt 3")
	if err != nil {
		t.Fatal(err)
	}
	if o3.Price != 75000 || !o3.FirstBuyReserved {
		t.Fatalf("after rejection first-buy not reusable: %+v", o3)
	}
}

// Bug 2: awaiting_payment expires, releasing coupon + wallet share
// exactly once; a late verified payment refunds to the wallet.
func TestRound7AwaitingPaymentExpiry(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		return 200, map[string]any{"data": map[string]any{"authority": "AEXP1"}}, nil
	})
	h.seed(func(st *salesBotState) {
		st.Coupons["SALE10"] = &salesCoupon{Code: "SALE10", Kind: "percent",
			Value: 10, MaxUses: 1, Enabled: true}
	})
	rt := r7Runtime(h)
	u := r7User(rt, 222, 50000)
	order, _, _, err := rt.createPlanOrder(u, "new", r7Plan(), "", "SALE10", "wallet_online", "zarinpal", "")
	if err != nil {
		t.Fatal(err)
	}
	if order.Status != "awaiting_payment" || order.Price != 135000 ||
		order.WalletUsed != 50000 || order.PaymentExpiresAt <= rt.now {
		t.Fatalf("awaiting order = %+v", order)
	}
	if u.WalletBalance != 0 || rt.state.Coupons["SALE10"].UsedCount != 1 {
		t.Fatalf("holds not taken: balance %d coupon %d", u.WalletBalance, rt.state.Coupons["SALE10"].UsedCount)
	}
	order.PaymentExpiresAt = rt.now - 1
	if n := rt.expireAwaitingPayments(); n != 1 {
		t.Fatalf("expired = %d, want 1", n)
	}
	if order.Status != "rejected" || order.RejectReason != "payment_expired" {
		t.Fatalf("expired order = %+v", order)
	}
	if u.WalletBalance != 50000 || rt.state.Coupons["SALE10"].UsedCount != 0 {
		t.Fatalf("holds not released: balance %d coupon %d", u.WalletBalance, rt.state.Coupons["SALE10"].UsedCount)
	}
	// Sweep again: exactly-once release.
	if n := rt.expireAwaitingPayments(); n != 0 || u.WalletBalance != 50000 {
		t.Fatalf("second sweep n=%d balance=%d", n, u.WalletBalance)
	}
	// Late verified payment: external share lands in the wallet.
	if err := rt.completeOnlineOrder(order, "tx-late"); err != nil {
		t.Fatal(err)
	}
	if u.WalletBalance != 50000+85000 {
		t.Fatalf("late payment balance = %d, want 135000", u.WalletBalance)
	}
	if err := rt.completeOnlineOrder(order, "tx-late"); err == nil {
		t.Fatal("late payment credited twice")
	}
	if u.WalletBalance != 135000 {
		t.Fatalf("balance after repeat = %d", u.WalletBalance)
	}
}

// Bug 2: pending limit counts awaiting_payment on every create path.
func TestRound7PendingLimitCountsAwaiting(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		return 200, map[string]any{"data": map[string]any{"authority": "ALIM1"}}, nil
	})
	limit := 2
	h.seed(func(st *salesBotState) { st.Shop.PendingLimit = &limit })
	rt := r7Runtime(h)
	u := r7User(rt, 222, 0)
	for i := 0; i < 2; i++ {
		if _, _, _, err := rt.createTopupOrder(u, 50000, "online", "zarinpal", ""); err != nil {
			t.Fatalf("topup %d: %v", i, err)
		}
	}
	if _, _, _, err := rt.createTopupOrder(u, 50000, "online", "zarinpal", ""); err == nil {
		t.Fatal("third topup passed the pending limit")
	}
	if _, _, _, err := rt.createPlanOrder(u, "new", r7Plan(), "", "", "card", "", "receipt"); err == nil {
		t.Fatal("plan order passed the pending limit")
	}
	if _, _, _, err := rt.createPlanOrder(u, "new", r7Plan(), "", "", "online", "zarinpal", ""); err == nil {
		t.Fatal("online plan order passed the pending limit")
	}
}

// Bug 4: join retry is bound to the registered key; after the
// credential is used the join code is dead.
func TestRound7NodeJoinRetryBoundToKey(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)
	w := mtReq(t, h, http.MethodPost, "/api/nodes/gateways", `{"name":"n1"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("create gateway: %d %s", w.Code, w.Body.String())
	}
	var created map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	joinCode, _ := created["join_code"].(string)

	join := func(priv ed25519.PrivateKey, pubKey ed25519.PublicKey) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"join_code":%q,"instance_id":"inst-r7","public_key":%q}`,
			joinCode, hex.EncodeToString(pubKey))
		req := httptest.NewRequest(http.MethodPost, "/api/node/join", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		ts := time.Now().Unix()
		sum := sha256.Sum256([]byte(body))
		msg := fmt.Sprintf("%d.%s.%s", ts, "/api/node/join", hex.EncodeToString(sum[:]))
		req.Header.Set("X-Node-Timestamp", fmt.Sprint(ts))
		req.Header.Set("X-Node-Public-Key", hex.EncodeToString(pubKey))
		req.Header.Set("X-Node-Signature", hex.EncodeToString(ed25519.Sign(priv, []byte(msg))))
		rec := httptest.NewRecorder()
		pub.ServeHTTP(rec, req)
		return rec
	}

	w = join(mtNodePriv, mtNodePub)
	if w.Code != http.StatusOK {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	prov, _ := decodeBody(t, w)["credential"].(string)
	if prov == "" {
		t.Fatal("no provisional credential")
	}
	// Attacker: same code + instance, own key.
	atkPub, atkPriv, _ := ed25519.GenerateKey(nil)
	if w = join(atkPriv, atkPub); w.Code == http.StatusOK ||
		strings.Contains(w.Body.String(), prov) {
		t.Fatalf("attacker retry collected credential: %d %s", w.Code, w.Body.String())
	}
	// Legit retry (lost response) still works with the same key.
	if w = join(mtNodePriv, mtNodePub); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), prov) {
		t.Fatalf("legit retry: %d %s", w.Code, w.Body.String())
	}
	// After a heartbeat uses the credential, the code is dead even
	// for the right key.
	gateways, _ := ws.db.ListGateways()
	hb := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-r7"}`, gateways[0].ID)
	if w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, prov); w.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
	}
	if w = join(mtNodePriv, mtNodePub); w.Code == http.StatusOK {
		t.Fatalf("join code still live after credential use: %s", w.Body.String())
	}
}

// Bug 5: concurrent reseller creates cannot exceed the user cap.
func TestRound7ResellerCapRace(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	reseller := mtCreateReseller(t, ws, "caprace", database.NodeModeOwn, database.BillingLegacy, 1)
	now := time.Now().Unix()
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := ws.createResellerClient(reseller,
				resellerClientInput{Name: fmt.Sprintf("u%d", i), Days: 30}, now); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("created %d clients over a cap of 1", ok)
	}
}

// Bug 6: read key sees a masked discount code; orders:write/admin see it.
func TestRound7OrderDiscountCodeMasked(t *testing.T) {
	o := &salesBotOrder{ID: "o1", DiscountCode: "SALE10"}
	if got := orderView(o)["discount_code"]; got != "•••" {
		t.Fatalf("identity-less view discount_code = %v", got)
	}
	read := &pubIdentity{KeyID: "k1", Scopes: []string{publicapi.ScopeRead}}
	if got := orderViewFor(o, read)["discount_code"]; got != "•••" {
		t.Fatalf("read key discount_code = %v", got)
	}
	write := &pubIdentity{KeyID: "k2", Scopes: []string{publicapi.ScopeOrdersWrite}}
	if got := orderViewFor(o, write)["discount_code"]; got != "SALE10" {
		t.Fatalf("orders:write discount_code = %v", got)
	}
	admin := &pubIdentity{KeyID: "k3", Scopes: []string{publicapi.ScopeAdmin}}
	if got := orderViewFor(o, admin)["discount_code"]; got != "SALE10" {
		t.Fatalf("admin discount_code = %v", got)
	}
}

// Bug 7: CubePay tx id is deterministic across verify branches.
func TestRound7CubepayDeterministicTxID(t *testing.T) {
	if got := cubepayTxID("pay9", "auth1"); got != "cubepay:pay9" {
		t.Fatalf("cubepayTxID = %q", got)
	}
	if got := cubepayTxID(nil, "auth1"); got != "cubepay:auth1" {
		t.Fatalf("cubepayTxID fallback = %q", got)
	}
	if got := cubepayTxID("bad id with spaces", "auth1"); got != "cubepay:auth1" {
		t.Fatalf("cubepayTxID unclean = %q", got)
	}
	// Server-verify branch surfaces the response payment_id.
	newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		jsonReply(w, `{"success":true,"order_id":"ord1","amount":150000,"payment_id":"pay9"}`)
	})
	def, cfg := gwTestCfg("cubepay", map[string]string{"api_key": "key1"})
	ok, tx := gwTestVerify(def, cfg, "auth1", nil, nil, nil, "")
	if !ok || tx != "cubepay:pay9" {
		t.Fatalf("cubepay server verify = %v %q, want cubepay:pay9", ok, tx)
	}
}
