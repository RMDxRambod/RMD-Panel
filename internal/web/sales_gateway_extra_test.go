package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// fakeGatewayServer stands in for a gateway's HTTPS API: the
// salesGatewayDo seam is pointed at a real httptest server (path,
// query, headers and body preserved; the fixed gateway host is
// swapped out), so create/verify run over actual HTTP.
type fakeGatewayServer struct {
	t       *testing.T
	handler func(w http.ResponseWriter, r *http.Request, body []byte)
	mu      sync.Mutex
	reqs    []salesGatewayRequest
	bodies  [][]byte
}

func newFakeGatewayServer(t *testing.T,
	handler func(w http.ResponseWriter, r *http.Request, body []byte)) *fakeGatewayServer {
	t.Helper()
	f := &fakeGatewayServer{t: t, handler: handler}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.handler(w, r, body)
	}))
	t.Cleanup(srv.Close)
	old := salesGatewayDo
	salesGatewayDo = func(ctx context.Context, req salesGatewayRequest) (int, map[string]any, error) {
		f.mu.Lock()
		f.reqs = append(f.reqs, req)
		f.mu.Unlock()
		u, err := url.Parse(req.URL)
		if err != nil {
			t.Fatalf("gateway url %q: %v", req.URL, err)
		}
		var body io.Reader
		var raw []byte
		if req.JSONBody != nil {
			raw, _ = json.Marshal(req.JSONBody)
			body = bytes.NewReader(raw)
		} else if req.FormBody != nil {
			raw = []byte(req.FormBody.Encode())
			body = bytes.NewReader(raw)
		}
		f.mu.Lock()
		f.bodies = append(f.bodies, raw)
		f.mu.Unlock()
		httpReq, err := http.NewRequestWithContext(ctx, req.Method,
			srv.URL+u.EscapedPath()+"?"+u.RawQuery, body)
		if err != nil {
			t.Fatal(err)
		}
		if req.JSONBody != nil {
			httpReq.Header.Set("Content-Type", "application/json")
		} else if req.FormBody != nil {
			httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for k, v := range req.Headers {
			httpReq.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		respRaw, _ := io.ReadAll(resp.Body)
		data := map[string]any{}
		_ = json.Unmarshal(respRaw, &data)
		return resp.StatusCode, data, nil
	}
	t.Cleanup(func() { salesGatewayDo = old })
	return f
}

func (f *fakeGatewayServer) lastBody() map[string]any {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]any{}
	if len(f.bodies) > 0 {
		_ = json.Unmarshal(f.bodies[len(f.bodies)-1], &out)
	}
	return out
}

func gwTestCfg(id string, fields map[string]string) (salesGatewayDef, *salesGatewayConfig) {
	def, ok := salesGatewayDefByID(id)
	if !ok {
		panic("unknown gateway " + id)
	}
	return def, &salesGatewayConfig{Enabled: true, Fields: fields}
}

func gwTestCreate(t *testing.T, def salesGatewayDef, cfg *salesGatewayConfig) (string, string, string) {
	t.Helper()
	payURL, ref, note, err := gatewayCreate(context.Background(), def, cfg,
		150000, "ord1", "https://panel.example.org/telegram/sales-bot/webhook?pay=callback&gw="+def.ID+"&order=ord1")
	if err != nil {
		t.Fatalf("%s create: %v", def.ID, err)
	}
	return payURL, ref, note
}

func gwTestVerify(def salesGatewayDef, cfg *salesGatewayConfig, ref string,
	params map[string]any, rawBody []byte, headers http.Header, clientIP string) (bool, string) {
	order := &salesBotOrder{ID: "ord1", GatewayID: def.ID, GatewayRef: ref, Price: 150000}
	return gatewayVerify(context.Background(), def, cfg, 150000, order,
		params, rawBody, headers, clientIP)
}

func gwHMACHex(newHash func() hash.Hash, secret string, body []byte) string {
	mac := hmac.New(newHash, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// paramsFromJSON decodes a webhook body the way the callback does.
func paramsFromJSON(t *testing.T, raw string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	params := map[string]any{}
	if err := dec.Decode(&params); err != nil {
		t.Fatal(err)
	}
	return params
}

func jsonReply(w http.ResponseWriter, payload string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(payload))
}

func TestGatewayRegistryComplete(t *testing.T) {
	want := []string{"zarinpal", "tronado", "tonpay", "cubepay", "blupal",
		"variza", "abangateway", "nowpayments", "plisio", "atlaspay",
		"rialit", "tetraminator", "residesh", "custom_api", "payment_connector"}
	if len(salesGatewayDefs) != len(want) {
		t.Fatalf("gateway defs = %d, want %d", len(salesGatewayDefs), len(want))
	}
	for i, id := range want {
		if salesGatewayDefs[i].ID != id {
			t.Errorf("def[%d] = %s, want %s", i, salesGatewayDefs[i].ID, id)
		}
	}
	for _, id := range []string{"blupal", "variza", "atlaspay", "rialit"} {
		if !salesPanelWebhookGateways[id] {
			t.Errorf("%s missing from panel webhook gateways", id)
		}
	}
	// Base-URL gateways refuse non-public / non-HTTPS bases.
	def, cfg := gwTestCfg("abangateway", map[string]string{
		"base_url": "http://pay.example.org", "api_key": "k"})
	if cfg.configured(def) {
		t.Error("abangateway http base_url configured")
	}
	cfg.Fields["base_url"] = "https://127.0.0.1"
	if cfg.configured(def) {
		t.Error("abangateway IP base_url configured")
	}
	cfg.Fields["base_url"] = "https://pay.example.org"
	if !cfg.configured(def) {
		t.Error("abangateway public https base_url not configured")
	}
}

func TestGatewayTronado(t *testing.T) {
	f := newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		switch r.URL.Path {
		case "/Tron/GetPriceToToman":
			jsonReply(w, `{"TronPriceToman":10000}`)
		case "/api/v5/GetOrderToken":
			if r.URL.Query().Get("wageFromBusinessPercentage") != "5" {
				t.Errorf("wage query = %q", r.URL.RawQuery)
			}
			if r.Header.Get("x-api-key") != "key1" {
				t.Errorf("x-api-key = %q", r.Header.Get("x-api-key"))
			}
			jsonReply(w, `{"Token":"tok123"}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	})
	def, cfg := gwTestCfg("tronado", map[string]string{
		"api_key": "key1", "wallet_address": "TWallet", "ipn_secret": "ipn",
		"wage_percent_optional": "5"})
	payURL, ref, note := gwTestCreate(t, def, cfg)
	if !strings.Contains(payURL, "t.me/tronado_robot/customerpayment?startapp=tok123") ||
		ref != "ord1" || note != "" {
		t.Fatalf("tronado create = %q %q %q", payURL, ref, note)
	}
	if body := f.lastBody(); body["TronAmount"] != float64(15) ||
		body["PaymentID"] != "ord1" || body["WalletAddress"] != "TWallet" {
		t.Errorf("tronado order body = %v", body)
	}
	raw := `{"PaymentId":"ord1","OrderStatusID":30,"IsPaid":true,` +
		`"UserPaidTomanAmount":150000,"TomanAmountWithoutWage":142500}`
	headers := http.Header{"X-Tronado-Sig": {gwHMACHex(sha512.New, "ipn", []byte(raw))}}
	if ok, tx := gwTestVerify(def, cfg, ref, paramsFromJSON(t, raw), []byte(raw), headers, ""); !ok || tx != "tronado:ord1" {
		t.Errorf("tronado verify = %v %q", ok, tx)
	}
	bad := http.Header{"X-Tronado-Sig": {gwHMACHex(sha512.New, "wrong", []byte(raw))}}
	if ok, _ := gwTestVerify(def, cfg, ref, paramsFromJSON(t, raw), []byte(raw), bad, ""); ok {
		t.Error("tronado verify accepted bad signature")
	}
	low := `{"PaymentId":"ord1","OrderStatusID":30,` +
		`"UserPaidTomanAmount":100000,"TomanAmountWithoutWage":95000}`
	headers.Set("X-Tronado-Sig", gwHMACHex(sha512.New, "ipn", []byte(low)))
	if ok, _ := gwTestVerify(def, cfg, ref, paramsFromJSON(t, low), []byte(low), headers, ""); ok {
		t.Error("tronado verify accepted low amount")
	}
	missing := `{"PaymentId":"ord1","OrderStatusID":30,"UserPaidTomanAmount":150000}`
	headers.Set("X-Tronado-Sig", gwHMACHex(sha512.New, "ipn", []byte(missing)))
	if ok, _ := gwTestVerify(def, cfg, ref, paramsFromJSON(t, missing), []byte(missing), headers, ""); ok {
		t.Error("tronado verify accepted missing Toman field")
	}
}

func TestGatewayCubepay(t *testing.T) {
	f := newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if r.URL.Path != "/pay/create-order.php" {
			w.WriteHeader(404)
			return
		}
		jsonReply(w, `{"success":true,"pay_page_url":"https://cubevps.ir/p/1",`+
			`"authority":"auth1","pay_amount_toman":165123}`)
	})
	def, cfg := gwTestCfg("cubepay", map[string]string{
		"api_key": "key1", "fee_optional": "10"})
	payURL, ref, note := gwTestCreate(t, def, cfg)
	if payURL != "https://cubevps.ir/p/1" || ref != "auth1" ||
		!strings.Contains(note, "165,123") {
		t.Fatalf("cubepay create = %q %q %q", payURL, ref, note)
	}
	if body := f.lastBody(); body["price_amount"] != float64(165000) {
		t.Errorf("cubepay price_amount = %v, want 165000 (10%% fee)", body["price_amount"])
	}
	// Server-to-server verify: paid amount must cover the order.
	newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		jsonReply(w, `{"success":true,"order_id":"ord1","amount":165123}`)
	})
	if ok, _ := gwTestVerify(def, cfg, ref, nil, nil, nil, ""); !ok {
		t.Error("cubepay verify failed")
	}
	newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		jsonReply(w, `{"success":true,"order_id":"ord1","amount":100000}`)
	})
	if ok, _ := gwTestVerify(def, cfg, ref, nil, nil, nil, ""); ok {
		t.Error("cubepay verify accepted low amount")
	}
	// Signed crypto callback (authority differs from stored ref).
	sig := gwHMACHex(sha256.New, "key1", []byte("ord1|paid|150000"))
	params := map[string]any{"authority": "crypto1", "order_id": "ord1",
		"status": "paid", "amount": "150000", "sig": sig, "payment_id": "pay9"}
	// Round 11: unsigned payment_id never becomes the tx id.
	if ok, tx := gwTestVerify(def, cfg, ref, params, nil, nil, ""); !ok || tx != "cubepay:auth1" {
		t.Errorf("cubepay crypto verify = %v %q", ok, tx)
	}
	params["sig"] = gwHMACHex(sha256.New, "wrong", []byte("ord1|paid|150000"))
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, nil, ""); ok {
		t.Error("cubepay crypto verify accepted bad signature")
	}
	params["amount"] = "1000"
	params["sig"] = gwHMACHex(sha256.New, "key1", []byte("ord1|paid|1000"))
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, nil, ""); ok {
		t.Error("cubepay crypto verify accepted signed low amount")
	}
}

func TestGatewayVariza(t *testing.T) {
	newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if r.URL.Path != "/api/v1/pay" {
			w.WriteHeader(404)
			return
		}
		jsonReply(w, `{"pay_url":"https://variza.ir/p/slug1","slug":"slug1"}`)
	})
	def, cfg := gwTestCfg("variza", map[string]string{
		"api_key": "key1", "webhook_secret": "whsec"})
	payURL, ref, _ := gwTestCreate(t, def, cfg)
	if payURL == "" || ref != "slug1" {
		t.Fatalf("variza create = %q %q", payURL, ref)
	}
	raw := `{"event":"payment.paid","slug":"slug1","amount":150000}`
	headers := http.Header{"X-Webhook-Signature": {gwHMACHex(sha256.New, "whsec", []byte(raw))}}
	if ok, _ := gwTestVerify(def, cfg, ref, paramsFromJSON(t, raw), []byte(raw), headers, ""); !ok {
		t.Error("variza verify failed")
	}
	bad := http.Header{"X-Webhook-Signature": {gwHMACHex(sha256.New, "wrong", []byte(raw))}}
	if ok, _ := gwTestVerify(def, cfg, ref, paramsFromJSON(t, raw), []byte(raw), bad, ""); ok {
		t.Error("variza verify accepted bad signature")
	}
	low := `{"event":"payment.paid","slug":"slug1","amount":1000}`
	headers.Set("X-Webhook-Signature", gwHMACHex(sha256.New, "whsec", []byte(low)))
	if ok, _ := gwTestVerify(def, cfg, ref, paramsFromJSON(t, low), []byte(low), headers, ""); ok {
		t.Error("variza verify accepted low amount")
	}
}

func TestGatewayAbangateway(t *testing.T) {
	verifyAmount := "1500000"
	f := newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		switch r.URL.Path {
		case "/gw/create":
			jsonReply(w, `{"success":true,"authority":"abn_xyz","payable_toman":150500}`)
		case "/gw/verify":
			jsonReply(w, `{"success":true,"order_id":"ord1","amount":`+verifyAmount+`}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	})
	def, cfg := gwTestCfg("abangateway", map[string]string{
		"base_url": "https://pay.example.org/gw", "api_key": "key1"})
	payURL, ref, note := gwTestCreate(t, def, cfg)
	if payURL != "https://pay.example.org/pay/xyz" || ref != "abn_xyz" ||
		!strings.Contains(note, "150,500") {
		t.Fatalf("aban create = %q %q %q", payURL, ref, note)
	}
	if len(f.reqs) == 0 || f.reqs[0].PinnedHost != "pay.example.org" {
		t.Errorf("aban create not SSRF-pinned: %+v", f.reqs)
	}
	if ok, _ := gwTestVerify(def, cfg, ref, nil, nil, nil, ""); !ok {
		t.Error("aban verify failed")
	}
	verifyAmount = "1000000" // rial below 150000 toman
	if ok, _ := gwTestVerify(def, cfg, ref, nil, nil, nil, ""); ok {
		t.Error("aban verify accepted low rial amount")
	}
}

func TestGatewayNowpayments(t *testing.T) {
	f := newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		jsonReply(w, `{"invoice_url":"https://nowpayments.io/i/1","id":4242}`)
	})
	def, cfg := gwTestCfg("nowpayments", map[string]string{
		"api_key": "key1", "ipn_secret": "ipn", "toman_per_usd": "50000"})
	payURL, ref, _ := gwTestCreate(t, def, cfg)
	if payURL == "" || ref != "4242" {
		t.Fatalf("nowpayments create = %q %q", payURL, ref)
	}
	if body := f.lastBody(); body["price_amount"] != float64(3) ||
		body["price_currency"] != "usd" || body["order_id"] != "ord1" {
		t.Errorf("nowpayments body = %v", body)
	}
	// Canonical signed body, exactly as Python json.dumps(sort_keys).
	canonical := `{"actually_paid":0.5,"invoice_id":"4242","order_id":"ord1",` +
		`"pay_amount":0.5,"payment_id":777,"payment_status":"finished","price_amount":3}`
	params := map[string]any{
		"invoice_id": "4242", "order_id": "ord1",
		"payment_id": json.Number("777"), "payment_status": "finished",
		"price_amount":  json.Number("3"),
		"actually_paid": json.Number("0.5"), "pay_amount": json.Number("0.5"),
	}
	headers := http.Header{"X-Nowpayments-Sig": {gwHMACHex(sha512.New, "ipn", []byte(canonical))}}
	if ok, tx := gwTestVerify(def, cfg, ref, params, nil, headers, ""); !ok || tx != "nowpayments:777" {
		t.Errorf("nowpayments verify = %v %q", ok, tx)
	}
	bad := http.Header{"X-Nowpayments-Sig": {gwHMACHex(sha512.New, "wrong", []byte(canonical))}}
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, bad, ""); ok {
		t.Error("nowpayments verify accepted bad signature")
	}
	lowCanonical := strings.Replace(canonical, `"price_amount":3`, `"price_amount":2`, 1)
	params["price_amount"] = json.Number("2")
	headers.Set("X-Nowpayments-Sig", gwHMACHex(sha512.New, "ipn", []byte(lowCanonical)))
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, headers, ""); ok {
		t.Error("nowpayments verify accepted low price_amount")
	}
}

func TestGatewayPlisio(t *testing.T) {
	var gotQuery url.Values
	newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/invoices/new" {
			t.Errorf("plisio create = %s %s", r.Method, r.URL.Path)
		}
		gotQuery = r.URL.Query()
		jsonReply(w, `{"data":{"invoice_url":"https://plisio.net/i/1","txn_id":"txn1"}}`)
	})
	def, cfg := gwTestCfg("plisio", map[string]string{
		"api_key": "key1", "toman_per_trx": "10000"})
	payURL, ref, _ := gwTestCreate(t, def, cfg)
	if payURL == "" || ref != "txn1" {
		t.Fatalf("plisio create = %q %q", payURL, ref)
	}
	if gotQuery.Get("currency") != "TRX" || gotQuery.Get("amount") != "15.0" ||
		gotQuery.Get("order_number") != "ord1" || gotQuery.Get("api_key") != "key1" ||
		!strings.Contains(gotQuery.Get("callback_url"), "&json=true") {
		t.Errorf("plisio query = %v", gotQuery)
	}
	params := map[string]any{
		"amount": "15.0", "currency": "TRX", "order_number": "ord1",
		"status": "completed", "txn_id": "txn1",
	}
	// PHP-serialized sorted body, exactly as the host builds it.
	serialized := `a:5:{s:6:"amount";s:4:"15.0";s:8:"currency";s:3:"TRX";` +
		`s:12:"order_number";s:4:"ord1";s:6:"status";s:9:"completed";` +
		`s:6:"txn_id";s:4:"txn1";}`
	params["verify_hash"] = gwHMACHex(md5.New, "key1", []byte(serialized))
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, nil, ""); !ok {
		t.Error("plisio verify failed")
	}
	params["verify_hash"] = gwHMACHex(md5.New, "wrong", []byte(serialized))
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, nil, ""); ok {
		t.Error("plisio verify accepted bad hash")
	}
	params["status"] = "pending"
	pending := strings.Replace(serialized, `s:9:"completed"`, `s:7:"pending"`, 1)
	params["verify_hash"] = gwHMACHex(md5.New, "key1", []byte(pending))
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, nil, ""); ok {
		t.Error("plisio verify accepted pending status")
	}
}

func TestGatewayAtlaspay(t *testing.T) {
	received := "151000"
	newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/orders":
			jsonReply(w, `{"customerStartLink":"https://t.me/atlaspay_bot?start=1",`+
				`"orderId":"ao1","totalAmountToman":151000}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/orders/ao1":
			jsonReply(w, `{"status":"confirmed","paid":true,"merchantOrderRef":"ord1",`+
				`"baseAmountToman":150000,"totalAmountToman":151000,`+
				`"actualReceivedAmountToman":`+received+`}`)
		default:
			w.WriteHeader(404)
		}
	})
	def, cfg := gwTestCfg("atlaspay", map[string]string{"api_key": "key1"})
	payURL, ref, note := gwTestCreate(t, def, cfg)
	if payURL == "" || ref != "ao1:151000" || !strings.Contains(note, "151,000") {
		t.Fatalf("atlaspay create = %q %q %q", payURL, ref, note)
	}
	if ok, _ := gwTestVerify(def, cfg, ref, nil, nil, nil, ""); !ok {
		t.Error("atlaspay verify failed")
	}
	received = "100000"
	if ok, _ := gwTestVerify(def, cfg, ref, nil, nil, nil, ""); ok {
		t.Error("atlaspay verify accepted low received amount")
	}
	received = "151000"
	// With a webhook secret configured, a bad signature rejects
	// before any inquiry.
	cfg.Fields["webhook_secret_optional"] = "whsec"
	raw := []byte(`{"orderId":"ao1"}`)
	bad := http.Header{"X-Webhook-Signature": {gwHMACHex(sha256.New, "wrong", raw)}}
	if ok, _ := gwTestVerify(def, cfg, ref, paramsFromJSON(t, string(raw)), raw, bad, ""); ok {
		t.Error("atlaspay verify accepted bad webhook signature")
	}
	good := http.Header{"X-Webhook-Signature": {gwHMACHex(sha256.New, "whsec", raw)}}
	if ok, _ := gwTestVerify(def, cfg, ref, paramsFromJSON(t, string(raw)), raw, good, ""); !ok {
		t.Error("atlaspay verify with good signature failed")
	}
}

func TestGatewayRialit(t *testing.T) {
	statusAmount := "150000"
	newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		switch r.URL.Path {
		case "/api/v1/send":
			jsonReply(w, `{"token":"tok1","amount":150000}`)
		case "/api/v1/status/tok1":
			jsonReply(w, `{"status":"paid","token":"tok1","order_id":"ord1",`+
				`"amount":`+statusAmount+`,"reference":"ref9"}`)
		default:
			w.WriteHeader(404)
		}
	})
	def, cfg := gwTestCfg("rialit", map[string]string{"api_key": "key1"})
	payURL, ref, _ := gwTestCreate(t, def, cfg)
	if payURL != "https://pay.rialit.io/v1/tok1" || ref != "tok1" {
		t.Fatalf("rialit create = %q %q", payURL, ref)
	}
	params := paramsFromJSON(t, `{"type":"payment.paid","data":{"id":"tok1","order_id":"ord1"}}`)
	if ok, tx := gwTestVerify(def, cfg, ref, params, nil, nil, ""); !ok || tx != "rialit:ref9" {
		t.Errorf("rialit verify = %v %q", ok, tx)
	}
	statusAmount = "1000"
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, nil, ""); ok {
		t.Error("rialit verify accepted amount mismatch")
	}
	statusAmount = "150000"
	cfg.Fields["trusted_ips_optional"] = "203.0.113.7, 198.51.100.2"
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, nil, "192.0.2.1"); ok {
		t.Error("rialit verify accepted untrusted client IP")
	}
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, nil, "203.0.113.7"); !ok {
		t.Error("rialit verify rejected trusted client IP")
	}
	// Amount range is enforced at create, like the host.
	if _, _, _, err := gatewayCreate(context.Background(), def, cfg, 1000, "ord1",
		"https://panel.example.org/cb"); err == nil {
		t.Error("rialit create accepted out-of-range amount")
	}
}

func TestGatewayTetraminator(t *testing.T) {
	inquiryAmount := "150000"
	f := newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		switch r.URL.Path {
		case "/v1/invoice/create":
			jsonReply(w, `{"status":true,"pay_id":"pay1","url":"https://tetraminator.com/p/1"}`)
		case "/v1/payment/inquiry/pay1":
			jsonReply(w, `{"pay_id":"pay1","status":true,"payment_status":"paid",`+
				`"amount":`+inquiryAmount+`}`)
		default:
			w.WriteHeader(404)
		}
	})
	def, cfg := gwTestCfg("tetraminator", map[string]string{"api_key": "key1"})
	payURL, ref, _ := gwTestCreate(t, def, cfg)
	payID, cbToken, found := strings.Cut(ref, ":")
	if payURL == "" || !found || payID != "pay1" || len(cbToken) != 40 {
		t.Fatalf("tetraminator create = %q ref %q", payURL, ref)
	}
	if cb, _ := f.lastBody()["callback_url"].(string); !strings.Contains(cb, "&cb="+cbToken) {
		t.Errorf("tetraminator callback_url = %q", cb)
	}
	if ok, _ := gwTestVerify(def, cfg, ref,
		map[string]any{"cb": cbToken}, nil, nil, ""); !ok {
		t.Error("tetraminator verify failed")
	}
	if ok, _ := gwTestVerify(def, cfg, ref,
		map[string]any{"cb": "wrong"}, nil, nil, ""); ok {
		t.Error("tetraminator verify accepted wrong cb token")
	}
	inquiryAmount = "1000"
	if ok, _ := gwTestVerify(def, cfg, ref,
		map[string]any{"cb": cbToken}, nil, nil, ""); ok {
		t.Error("tetraminator verify accepted amount mismatch")
	}
}

func TestGatewayResidesh(t *testing.T) {
	paidAmount := "150000"
	f := newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/orders":
			jsonReply(w, `{"order_id":"ro1","ref":"ord1","pay_toman":150123,`+
				`"card_number":"6037-0000-0000-0000","card_holder":"<b>Holder</b>",`+
				`"bank":"Bank"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/orders/ro1":
			jsonReply(w, `{"status":"paid","ref":"ord1","amount_toman":`+paidAmount+`}`)
		default:
			w.WriteHeader(404)
		}
	})
	def, cfg := gwTestCfg("residesh", map[string]string{
		"base_url": "https://pay.example.org", "api_key": "key1"})
	payURL, ref, note := gwTestCreate(t, def, cfg)
	if payURL != "" || ref != "ro1" {
		t.Fatalf("residesh create = %q %q", payURL, ref)
	}
	if !strings.Contains(note, "150,123") ||
		!strings.Contains(note, "<code>6037-0000-0000-0000</code>") ||
		strings.Contains(note, "<b>Holder</b>") ||
		!strings.Contains(note, "&lt;b&gt;Holder&lt;/b&gt;") {
		t.Errorf("residesh note = %q", note)
	}
	if len(f.reqs) == 0 || f.reqs[0].PinnedHost != "pay.example.org" {
		t.Errorf("residesh create not SSRF-pinned: %+v", f.reqs)
	}
	params := map[string]any{"event": "order.paid", "order_id": "ro1", "ref": "ord1"}
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, nil, ""); !ok {
		t.Error("residesh verify failed")
	}
	paidAmount = "1000"
	if ok, _ := gwTestVerify(def, cfg, ref, params, nil, nil, ""); ok {
		t.Error("residesh verify accepted low amount")
	}
	paidAmount = "150000"
	raw := []byte(`{"event":"order.paid","order_id":"ro1","ref":"ord1"}`)
	bad := http.Header{"X-Residesh-Signature": {gwHMACHex(sha256.New, "wrong", raw)}}
	if ok, _ := gwTestVerify(def, cfg, ref, paramsFromJSON(t, string(raw)), raw, bad, ""); ok {
		t.Error("residesh verify accepted bad signature")
	}
	good := http.Header{"X-Residesh-Signature": {gwHMACHex(sha256.New, "key1", raw)}}
	if ok, _ := gwTestVerify(def, cfg, ref, paramsFromJSON(t, string(raw)), raw, good, ""); !ok {
		t.Error("residesh verify with good signature failed")
	}
}

// The callback order resolution: panel webhooks carry no order id.
func TestGatewayCallbackOrderResolution(t *testing.T) {
	rt := &salesBotRuntime{state: &salesBotState{Orders: map[string]*salesBotOrder{
		"ord1": {ID: "ord1", GatewayID: "variza", GatewayRef: "slug1",
			Status: "awaiting_payment", CreatedAt: 100},
		"ord2": {ID: "ord2", GatewayID: "atlaspay", GatewayRef: "ao1:151000",
			Status: "awaiting_payment", CreatedAt: 200},
		"ord3": {ID: "ord3", GatewayID: "rialit", GatewayRef: "tok1",
			Status: "awaiting_payment", CreatedAt: 300},
		"ord4": {ID: "ord4", GatewayID: "blupal", GatewayRef: "inv1",
			Status: "awaiting_payment", CreatedAt: 400},
	}}}
	cases := []struct {
		gw     string
		params map[string]any
		want   string
	}{
		{"variza", map[string]any{"slug": "slug1"}, "ord1"},
		{"atlaspay", map[string]any{"orderId": "ao1"}, "ord2"},
		{"atlaspay", map[string]any{"merchantOrderRef": "ord2"}, "ord2"},
		{"rialit", map[string]any{"data": map[string]any{"id": "tok1"}}, "ord3"},
		{"blupal", map[string]any{"invoice_id": "inv1"}, "ord4"},
		{"variza", map[string]any{"slug": "slug1", "order_id": "ord2"}, "ord1"},
		{"variza", map[string]any{"slug": "nope"}, ""},
		{"blupal", map[string]any{"slug": "slug1"}, ""}, // gateway must match
	}
	for _, c := range cases {
		got := resolveGatewayCallbackOrder(rt, c.gw, "", c.params)
		gotID := ""
		if got != nil {
			gotID = got.ID
		}
		if gotID != c.want {
			t.Errorf("resolve %s %v = %q, want %q", c.gw, c.params, gotID, c.want)
		}
	}
	if got := resolveGatewayCallbackOrder(rt, "variza", "ord2", nil); got != nil {
		t.Error("explicit order id with wrong gateway resolved")
	}
}

// salesGatewayDo itself: GET query and form bodies over real HTTP.
func TestSalesGatewayDoFormAndQuery(t *testing.T) {
	var gotForm url.Values
	var gotQuery url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query()
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			gotForm = r.PostForm
			if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
				t.Errorf("form content-type = %q", ct)
			}
		}
		jsonReply(w, `{"ok":true}`)
	}))
	defer srv.Close()
	status, data, err := salesGatewayDo(context.Background(), salesGatewayRequest{
		Method:   http.MethodPost,
		URL:      srv.URL + "/pay?x=1",
		FormBody: url.Values{"amount": {"150000"}},
	})
	if err != nil || status != 200 || data["ok"] != true {
		t.Fatalf("form do = %d %v %v", status, data, err)
	}
	if gotForm.Get("amount") != "150000" || gotQuery.Get("x") != "1" {
		t.Errorf("form=%v query=%v", gotForm, gotQuery)
	}
}

// Panel-registered webhook end to end: Variza's signed webhook
// lands on the callback without an order id, resolves the order
// by slug, and settles it; a bad signature settles nothing.
func TestGatewayPanelWebhookWithoutOrderID(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Shop.Gateways["variza"] = &salesGatewayConfig{
			Enabled: true,
			Fields:  map[string]string{"api_key": "k", "webhook_secret": "whsec"},
		}
		st.Orders["ord-variza"] = &salesBotOrder{
			ID: "ord-variza", Kind: "topup", TelegramUserID: 222,
			Price: 150000, Status: "awaiting_payment", PayMethod: "online",
			GatewayID: "variza", GatewayRef: "slug1",
		}
	})
	post := func(raw, secret string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost,
			salesBotWebhookPath+"?pay=callback&gw=variza",
			strings.NewReader(raw))
		req.Host = "panel.rmd.ir"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Webhook-Signature",
			gwHMACHex(sha256.New, secret, []byte(raw)))
		w := httptest.NewRecorder()
		h.ws.BuildHandler().ServeHTTP(w, req)
		return w
	}
	raw := `{"event":"payment.paid","slug":"slug1","amount":150000}`
	if w := post(raw, "wrong"); !strings.Contains(w.Body.String(), "تأیید نشد") {
		t.Errorf("bad-signature webhook page = %q", w.Body.String())
	}
	if got := h.ws.loadSalesBotState().Orders["ord-variza"].Status; got != "awaiting_payment" {
		t.Fatalf("order settled on bad signature: %s", got)
	}
	if w := post(raw, "whsec"); !strings.Contains(w.Body.String(), "شارژ شد") {
		t.Errorf("signed webhook page = %q", w.Body.String())
	}
	st := h.ws.loadSalesBotState()
	if got := st.Orders["ord-variza"].Status; got != "approved" {
		t.Fatalf("order status after webhook = %s, want approved", got)
	}
	if bal := st.Users["222"].WalletBalance; bal != 150000 {
		t.Errorf("wallet balance = %d, want 150000", bal)
	}
}
