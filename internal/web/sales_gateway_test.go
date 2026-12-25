package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeGatewayDo stands in for gateway HTTP APIs.
func fakeGatewayDo(t *testing.T, fn func(req salesGatewayRequest) (int, map[string]any, error)) {
	t.Helper()
	old := salesGatewayDo
	salesGatewayDo = func(_ context.Context, req salesGatewayRequest) (int, map[string]any, error) {
		return fn(req)
	}
	t.Cleanup(func() { salesGatewayDo = old })
}

func (h *shopHarness) callback(query string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodGet, salesBotWebhookPath+"?pay=callback&"+query, nil)
	req.Host = "panel.rmd.ir"
	w := httptest.NewRecorder()
	h.ws.BuildHandler().ServeHTTP(w, req)
	return w
}

func (h *shopHarness) enableZarinpal() {
	h.seed(func(st *salesBotState) {
		st.Shop.Gateways["zarinpal"] = &salesGatewayConfig{
			Enabled: true, Fields: map[string]string{"merchant_id": "m-123"},
		}
	})
}

// Zarinpal: online buy creates an awaiting order, the verified
// callback provisions exactly once, repeats are harmless, and an
// unverified callback changes nothing.
func TestGatewayZarinpalOnlinePurchase(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	verified := false
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		body, _ := req.JSONBody.(map[string]any)
		switch {
		case strings.Contains(req.URL, "request.json"):
			if body["amount"] != int64(150000) || body["merchant_id"] != "m-123" {
				t.Errorf("zarinpal request body = %v", body)
			}
			if cb, _ := body["callback_url"].(string); !strings.Contains(cb, "pay=callback") {
				t.Errorf("callback url = %q", cb)
			}
			return 200, map[string]any{"data": map[string]any{"authority": "A0001"}}, nil
		case strings.Contains(req.URL, "verify.json"):
			if !verified {
				return 200, map[string]any{"data": map[string]any{"message": "NOK"}}, nil
			}
			if body["amount"] != int64(150000) || body["authority"] != "A0001" {
				t.Errorf("zarinpal verify body = %v", body)
			}
			return 200, map[string]any{"data": map[string]any{
				"message": "Verified", "ref_id": float64(98765)}}, nil
		}
		return 404, nil, fmt.Errorf("unexpected %s", req.URL)
	})

	h.accept(222, "buyer")
	h.cb(222, "buyer", "menu:buy")
	h.cb(222, "buyer", "profile:gaming")
	h.cb(222, "buyer", "plan:gaming-30")
	h.cb(222, "buyer", h.fake.lastCallbackDataIn(222, "pay:"))
	h.cb(222, "buyer", "paymethod:online:zarinpal")
	if !strings.Contains(h.fake.allTextsTo(222), "StartPay") &&
		h.fake.lastCallbackDataIn(222, "menu:main") == "" {
		t.Fatalf("online payment screen missing: %q", h.fake.lastTextTo(222))
	}
	// Pay URL button present.
	foundPay := false
	for _, b := range h.fake.buttonsIn(222) {
		if u, _ := b["url"].(string); strings.Contains(u, "StartPay/A0001") {
			foundPay = true
		}
	}
	if !foundPay {
		t.Fatal("zarinpal pay URL button missing")
	}
	st := h.ws.loadSalesBotState()
	var order *salesBotOrder
	for _, o := range st.Orders {
		order = o
	}
	if order == nil || order.Status != "awaiting_payment" || order.GatewayRef != "A0001" {
		t.Fatalf("online order = %+v", order)
	}
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 0 {
		t.Fatal("subscription created before payment verification")
	}

	// Unverified callback: nothing settles.
	w := h.callback("gw=zarinpal&order=" + order.ID + "&Authority=A0001&Status=OK")
	if !strings.Contains(w.Body.String(), "تأیید نشد") {
		t.Errorf("unverified callback page = %q", w.Body.String())
	}
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 0 {
		t.Fatal("unverified callback provisioned")
	}

	// Verified callback provisions and delivers.
	verified = true
	w = h.callback("gw=zarinpal&order=" + order.ID + "&Authority=A0001&Status=OK")
	if !strings.Contains(w.Body.String(), "تأیید شد") {
		t.Errorf("verified callback page = %q", w.Body.String())
	}
	clients, _ := h.ws.clients.ListClients()
	if len(clients) != 1 {
		t.Fatalf("clients after verified callback = %d, want 1", len(clients))
	}
	st = h.ws.loadSalesBotState()
	if st.Orders[order.ID].Status != "approved" || !st.Orders[order.ID].Paid ||
		st.Orders[order.ID].GatewayTxID != "zarinpal:98765" {
		t.Errorf("settled order = %+v", st.Orders[order.ID])
	}
	expiry := clients[0].ExpiresAt
	// Repeat callback: no second subscription, no extension.
	h.callback("gw=zarinpal&order=" + order.ID + "&Authority=A0001&Status=OK")
	clients, _ = h.ws.clients.ListClients()
	if len(clients) != 1 || !clients[0].ExpiresAt.Equal(expiry) {
		t.Error("repeat callback changed the subscription")
	}
	// Wrong authority / unknown order are refused.
	h.callback("gw=zarinpal&order=" + order.ID + "&Authority=WRONG&Status=OK")
	h.callback("gw=zarinpal&order=deadbeef&Authority=A0001&Status=OK")
	sbAssertBuyerClean(t, h.fake.allTextsTo(222))
}

// Online wallet top-up settles through the same callback.
func TestGatewayOnlineTopup(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		if strings.Contains(req.URL, "request.json") {
			return 200, map[string]any{"data": map[string]any{"authority": "A0002"}}, nil
		}
		return 200, map[string]any{"data": map[string]any{"message": "Paid", "ref_id": float64(111)}}, nil
	})
	h.accept(222, "buyer")
	h.cb(222, "buyer", "menu:wallet")
	h.cb(222, "buyer", "wallet:topup")
	h.cb(222, "buyer", "topup:amount:100000")
	h.cb(222, "buyer", "topup:online:zarinpal")
	st := h.ws.loadSalesBotState()
	var order *salesBotOrder
	for _, o := range st.Orders {
		order = o
	}
	if order == nil || order.Kind != "topup" || order.Status != "awaiting_payment" {
		t.Fatalf("topup order = %+v", order)
	}
	h.callback("gw=zarinpal&order=" + order.ID + "&Authority=A0002&Status=OK")
	if got := h.user(222).WalletBalance; got != 100000 {
		t.Fatalf("balance after online topup = %d, want 100000", got)
	}
	h.callback("gw=zarinpal&order=" + order.ID + "&Authority=A0002&Status=OK")
	if got := h.user(222).WalletBalance; got != 100000 {
		t.Errorf("repeat topup callback double-credited: %d", got)
	}
}

// Custom API gateway: signed create + server-to-server verify, and a
// tampered signed webhook is refused. Base URL validation refuses
// non-public shapes.
func TestGatewayCustomSignedFlow(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Shop.Gateways["custom_api"] = &salesGatewayConfig{
			Enabled: true,
			Fields: map[string]string{
				"base_url": "https://pay.example.org", "api_key": "key-1",
				"signing_secret": "sign-1", "webhook_secret": "hook-1",
				"label_optional": "پرداخت امن",
			},
		}
	})
	var createdOrder string
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		if req.PinnedHost != "pay.example.org" {
			t.Errorf("custom call not pinned: %+v", req)
		}
		if req.Headers["Authorization"] != "Bearer key-1" ||
			!strings.HasPrefix(req.Headers["X-RMD-Signature"], "sha256=") {
			t.Errorf("custom headers = %v", req.Headers)
		}
		body, _ := req.JSONBody.(map[string]any)
		createdOrder, _ = body["order_id"].(string)
		if strings.HasSuffix(req.URL, "/payments") {
			return 200, map[string]any{
				"order_id": createdOrder, "amount_toman": float64(150000),
				"status": "pending", "ref": "ref-9",
				"payment_url": "https://pay.example.org/checkout/ref-9",
			}, nil
		}
		if strings.HasSuffix(req.URL, "/payments/verify") {
			return 200, map[string]any{
				"order_id": createdOrder, "amount_toman": float64(150000),
				"status": "paid", "ref": "ref-9", "transaction_id": "tx-9",
			}, nil
		}
		return 404, nil, fmt.Errorf("unexpected %s", req.URL)
	})
	h.accept(222, "buyer")
	h.cb(222, "buyer", "menu:buy")
	h.cb(222, "buyer", "profile:gaming")
	h.cb(222, "buyer", "plan:gaming-30")
	h.cb(222, "buyer", h.fake.lastCallbackDataIn(222, "pay:"))
	if h.fake.lastCallbackDataIn(222, "paymethod:online:custom_api") == "" {
		t.Fatalf("custom gateway choice missing: %q", h.fake.lastTextTo(222))
	}
	h.cb(222, "buyer", "paymethod:online:custom_api")
	st := h.ws.loadSalesBotState()
	var order *salesBotOrder
	for _, o := range st.Orders {
		order = o
	}
	if order == nil || order.GatewayRef != "ref-9" || order.Status != "awaiting_payment" {
		t.Fatalf("custom order = %+v", order)
	}
	// Signed webhook with a bad signature is refused even though the
	// verify endpoint would confirm.
	raw := fmt.Sprintf(`{"order_id":%q,"amount_toman":150000,"status":"paid","ref":"ref-9"}`, order.ID)
	req := httptest.NewRequest(http.MethodPost,
		salesBotWebhookPath+"?pay=callback&gw=custom_api&order="+order.ID,
		strings.NewReader(raw))
	req.Host = "panel.rmd.ir"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RMD-Webhook-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set("X-RMD-Webhook-Signature", "sha256=deadbeef")
	w := httptest.NewRecorder()
	h.ws.BuildHandler().ServeHTTP(w, req)
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 0 {
		t.Fatal("tampered webhook provisioned")
	}
	// Correctly signed webhook settles (verify still runs).
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte("hook-1"))
	mac.Write([]byte("custom_api." + ts + "."))
	mac.Write([]byte(raw))
	req = httptest.NewRequest(http.MethodPost,
		salesBotWebhookPath+"?pay=callback&gw=custom_api&order="+order.ID,
		strings.NewReader(raw))
	req.Host = "panel.rmd.ir"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RMD-Webhook-Timestamp", ts)
	req.Header.Set("X-RMD-Webhook-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	w = httptest.NewRecorder()
	h.ws.BuildHandler().ServeHTTP(w, req)
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 1 {
		t.Fatalf("signed webhook clients = %d, want 1; page %q", len(clients), w.Body.String())
	}

	for _, bad := range []string{
		"http://pay.example.org", "https://127.0.0.1", "https://10.0.0.5",
		"https://localhost", "https://pay.example.org:8443",
		"https://user:pass@pay.example.org", "",
	} {
		if err := validatePublicHTTPSBase(bad); err == nil {
			t.Errorf("base_url %q accepted, want refusal", bad)
		}
	}
	if err := validatePublicHTTPSBase("https://pay.example.org/base"); err != nil {
		t.Errorf("valid base_url refused: %v", err)
	}
}

// IP mode (no HTTPS domain): mini app and online payment explain
// themselves instead of offering dead links.
func TestShopIPModeDomainRequired(t *testing.T) {
	h := newShopHarness(t)
	h.ws.tlsSettings.Domain = ""
	h.enableZarinpal()

	req := httptest.NewRequest(http.MethodGet, salesBotWebhookPath+"?app=miniapp", nil)
	w := httptest.NewRecorder()
	h.ws.BuildHandler().ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable ||
		!strings.Contains(w.Body.String(), "دامنه") {
		t.Errorf("miniapp in IP mode = %d %q", w.Code, w.Body.String())
	}
	h.accept(222, "buyer")
	if h.fake.callbackDataIn(222, "menu:wallet") == "" {
		t.Error("wallet menu missing in IP mode")
	}
	for _, b := range h.fake.buttonsIn(222) {
		if _, ok := b["web_app"]; ok {
			t.Error("mini app button offered without a domain")
		}
	}
	h.cb(222, "buyer", "menu:buy")
	h.cb(222, "buyer", "profile:gaming")
	h.cb(222, "buyer", "plan:gaming-30")
	h.cb(222, "buyer", h.fake.lastCallbackDataIn(222, "pay:"))
	// Card screen directly; no online choice without a domain.
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "6037-0000-0000-0000") {
		t.Errorf("IP mode checkout should land on card screen: %q", text)
	}
	if h.fake.lastCallbackDataIn(222, "paymethod:online:zarinpal") != "" {
		t.Error("online choice offered without a domain")
	}
	// Admin shop names the requirement.
	h.cb(111, "admin", "adm:shop")
	if text := h.fake.lastTextTo(111); !strings.Contains(text, "domain") {
		t.Errorf("admin shop missing domain notice: %q", text)
	}
}

// TonPay and BluPal create/verify mirror the host contract (BluPal
// amounts are rial, i.e. toman x10).
func TestGatewayTonPayBluPalUnits(t *testing.T) {
	ctx := context.Background()
	tonDef, _ := salesGatewayDefByID("tonpay")
	tonCfg := &salesGatewayConfig{Enabled: true, Fields: map[string]string{"api_key": "k"}}
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		if strings.Contains(req.URL, "invoices/create") {
			return 200, map[string]any{
				"invoice_url": "https://tonpays.online/i/1", "invoice_id": float64(42)}, nil
		}
		return 200, map[string]any{
			"order_id": "ord1", "paid": true, "status": "completed",
			"request_amount": float64(150000), "final_amount": float64(150000)}, nil
	})
	payURL, ref, _, err := gatewayCreate(ctx, tonDef, tonCfg, 150000, "ord1", "https://panel.example.org/cb")
	if err != nil || payURL == "" || ref != "42" {
		t.Fatalf("tonpay create = %q %q %v", payURL, ref, err)
	}
	order := &salesBotOrder{ID: "ord1", GatewayRef: "42", Price: 150000}
	if ok, tx := gatewayVerify(ctx, tonDef, tonCfg, 150000, order, nil, nil, nil, ""); !ok || tx == "" {
		t.Errorf("tonpay verify = %v %q", ok, tx)
	}
	if ok, _ := gatewayVerify(ctx, tonDef, tonCfg, 999, order, nil, nil, nil, ""); ok {
		t.Error("tonpay verify accepted wrong amount")
	}

	bluDef, _ := salesGatewayDefByID("blupal")
	bluCfg := &salesGatewayConfig{Enabled: true, Fields: map[string]string{"api_key": "k"}}
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		if strings.Contains(req.URL, "invoices/create") {
			body, _ := req.JSONBody.(map[string]any)
			if body["amount"] != int64(1500000) {
				t.Errorf("blupal amount = %v, want rial 1500000", body["amount"])
			}
			return 200, map[string]any{
				"success": true, "payment_link": "https://blupal.net/p/1",
				"invoice_id": "inv1"}, nil
		}
		return 200, map[string]any{
			"success": true, "invoice_id": "inv1", "status": "PAID",
			"amount": float64(1500000), "final_amount": float64(1500000)}, nil
	})
	payURL, ref, _, err = gatewayCreate(ctx, bluDef, bluCfg, 150000, "ord1", "https://panel.example.org/cb")
	if err != nil || payURL == "" || ref != "inv1" {
		t.Fatalf("blupal create = %q %q %v", payURL, ref, err)
	}
	order.GatewayRef = "inv1"
	if ok, _ := gatewayVerify(ctx, bluDef, bluCfg, 150000, order, nil, nil, nil, ""); !ok {
		t.Error("blupal verify failed")
	}
}
