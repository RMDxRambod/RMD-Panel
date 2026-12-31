package web

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Round 75: sales backup export/restore require session
// reauth in handleSalesPanel; no/wrong password = 401 and
// nothing changes.
func TestRound75SalesBackupReauth(t *testing.T) {
	h := newShopHarness(t)
	post := func(payload string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost,
			"/api/sales-panel", strings.NewReader(payload))
		req.RemoteAddr = "203.0.113.9:5555"
		w := httptest.NewRecorder()
		h.ws.handleSalesPanel(w, req)
		return w
	}
	if w := post(`{"action":"backup_export","data":{}}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("backup_export no password = %d, want 401: %s",
			w.Code, w.Body.String())
	}
	if w := post(`{"action":"backup_export","data":{"current_password":"wrong-pass"}}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("backup_export wrong password = %d, want 401", w.Code)
	}
	if w := post(`{"action":"backup_export","data":{"current_password":"` +
		testAdminPassword + `"}}`); w.Code != http.StatusOK {
		t.Fatalf("backup_export with password = %d: %s",
			w.Code, w.Body.String())
	}
	restore := func(pw string) *httptest.ResponseRecorder {
		data := map[string]any{
			"format": "RMD-SALES-BACKUP-1", "confirm": true,
			"coupons": []map[string]any{{
				"code": "ROUND75", "kind": "percent",
				"value": 10, "enabled": true,
			}},
		}
		if pw != "" {
			data["current_password"] = pw
		}
		body, _ := json.Marshal(map[string]any{
			"action": "backup_restore", "data": data})
		return post(string(body))
	}
	if w := restore(""); w.Code != http.StatusUnauthorized {
		t.Fatalf("backup_restore no password = %d, want 401", w.Code)
	}
	if h.ws.loadSalesBotState().Coupons["ROUND75"] != nil {
		t.Fatal("backup_restore without password changed state")
	}
	if w := restore("wrong-pass"); w.Code != http.StatusUnauthorized {
		t.Fatalf("backup_restore wrong password = %d, want 401", w.Code)
	}
	if h.ws.loadSalesBotState().Coupons["ROUND75"] != nil {
		t.Fatal("backup_restore with wrong password changed state")
	}
	if w := restore(testAdminPassword); w.Code != http.StatusOK {
		t.Fatalf("backup_restore with password = %d: %s",
			w.Code, w.Body.String())
	}
	if h.ws.loadSalesBotState().Coupons["ROUND75"] == nil {
		t.Fatal("backup_restore with password did not apply")
	}
}

// Round 75 gateway parity with the host panel: empty-ref
// guards (Variza/Plisio), Plisio source_amount/source_currency
// precedence, Aban echoed-authority check.
func TestRound75GatewayParity(t *testing.T) {
	// Variza: signed webhook, empty slug, empty stored ref.
	def, cfg := gwTestCfg("variza", map[string]string{
		"api_key": "key1", "webhook_secret": "whsec"})
	raw := `{"event":"payment.paid","slug":"","amount":150000}`
	headers := http.Header{"X-Webhook-Signature": {
		gwHMACHex(sha256.New, "whsec", []byte(raw))}}
	if ok, _ := gwTestVerify(def, cfg, "",
		paramsFromJSON(t, raw), []byte(raw), headers, ""); ok {
		t.Error("variza verify accepted empty ref/slug")
	}

	// Plisio: empty ref, then source_* precedence.
	def, cfg = gwTestCfg("plisio", map[string]string{
		"api_key": "key1", "toman_per_trx": "10000"})
	sign := func(params map[string]any) map[string]any {
		body := map[string]any{}
		for k, v := range params {
			body[k] = v
		}
		params["verify_hash"] = gwHMACHex(md5.New, "key1",
			[]byte(phpSerialize(body)))
		return params
	}
	base := func() map[string]any {
		return map[string]any{
			"amount": "15.0", "currency": "TRX",
			"order_number": "ord1", "status": "completed",
			"txn_id": "txn1",
		}
	}
	emptyTxn := base()
	emptyTxn["txn_id"] = ""
	if ok, _ := gwTestVerify(def, cfg, "",
		sign(emptyTxn), nil, nil, ""); ok {
		t.Error("plisio verify accepted empty ref/txn_id")
	}
	// amount alone would cover (100 TRX), source_amount is
	// the real paid figure (1 TRX = 10000 toman): refuse.
	short := base()
	short["amount"] = "100"
	short["source_amount"] = "1"
	if ok, _ := gwTestVerify(def, cfg, "txn1",
		sign(short), nil, nil, ""); ok {
		t.Error("plisio verify judged amount before source_amount")
	}
	// source_currency wins over currency: BTC source refuses
	// even with currency=TRX.
	btc := base()
	btc["source_amount"] = "15.0"
	btc["source_currency"] = "BTC"
	if ok, _ := gwTestVerify(def, cfg, "txn1",
		sign(btc), nil, nil, ""); ok {
		t.Error("plisio verify ignored source_currency")
	}
	// And the honest shape still verifies.
	good := base()
	good["source_amount"] = "15.0"
	good["source_currency"] = "TRX"
	if ok, _ := gwTestVerify(def, cfg, "txn1",
		sign(good), nil, nil, ""); !ok {
		t.Error("plisio verify rejected honest source_* shape")
	}

	// Aban: echoed authority must be ours.
	echo := "abn_other"
	newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		jsonReply(w, `{"success":true,"order_id":"ord1","authority":"`+
			echo+`","amount":1500000}`)
	})
	def, cfg = gwTestCfg("abangateway", map[string]string{
		"base_url": "https://pay.example.org/gw", "api_key": "key1"})
	if ok, _ := gwTestVerify(def, cfg, "abn_xyz",
		nil, nil, nil, ""); ok {
		t.Error("aban verify accepted a different echoed authority")
	}
	echo = "abn_xyz"
	if ok, _ := gwTestVerify(def, cfg, "abn_xyz",
		nil, nil, nil, ""); !ok {
		t.Error("aban verify rejected matching echoed authority")
	}
}
