package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// signInitData builds a Telegram-valid initData string for tests.
func signInitData(t *testing.T, token string, userID int64, username string, authDate int64) string {
	t.Helper()
	userJSON := fmt.Sprintf(`{"id":%d,"username":%q,"first_name":"Ali","language_code":"fa"}`,
		userID, username)
	values := url.Values{
		"auth_date": {strconv.FormatInt(authDate, 10)},
		"query_id":  {"AAEtest"},
		"user":      {userJSON},
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+"="+values.Get(k))
	}
	secretMac := hmac.New(sha256.New, []byte("WebAppData"))
	secretMac.Write([]byte(token))
	mac := hmac.New(sha256.New, secretMac.Sum(nil))
	mac.Write([]byte(strings.Join(lines, "\n")))
	values.Set("hash", hex.EncodeToString(mac.Sum(nil)))
	return values.Encode()
}

func (h *shopHarness) miniAPI(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	// Round 4: initData is one-time; reuse the issued session
	// token, and mutating actions carry an idempotency key.
	if h.miniSess == nil {
		h.miniSess = map[string]string{}
	}
	init, _ := payload["init_data"].(string)
	if init != "" {
		if sess, ok := h.miniSess[init]; ok {
			payload = cloneMiniPayload(payload)
			delete(payload, "init_data")
			payload["session_token"] = sess
		}
	}
	switch payload["action"] {
	case "buy", "renew", "panel_buy", "panel_charge", "panel_trial", "topup", "gift", "ticket_create", "ticket_reply", "accept_rules", "wallet/transfer", "trial", "orders/continue-payment", "orders/resend", "sub/register-ip", "sub/reset-ip", "sub/auto-renew":
		if _, ok := payload["idempotency_key"]; !ok {
			payload = cloneMiniPayload(payload)
			h.miniIdemSeq++
			payload["idempotency_key"] = fmt.Sprintf("test-idem-%d", h.miniIdemSeq)
		}
	}
	raw, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, salesBotWebhookPath+"?app=api",
		strings.NewReader(string(raw)))
	req.Host = "panel.rmd.ir"
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ws.BuildHandler().ServeHTTP(w, req)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("miniapp api response %d not JSON: %q", w.Code, w.Body.String())
	}
	out["_status"] = float64(w.Code)
	if init != "" {
		if sess, _ := out["session_token"].(string); sess != "" {
			h.miniSess[init] = sess
		}
	}
	return out
}

func cloneMiniPayload(in map[string]any) map[string]any {
	out := make(map[string]any, len(in)+2)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (h *shopHarness) initData(userID int64, username string) string {
	return signInitData(h.t, h.ws.loadSalesBot().Token, userID, username, time.Now().Unix())
}

// Mini app page: served on the webhook path, frameable by Telegram
// only, and carries the initData flow.
func TestMiniAppPage(t *testing.T) {
	h := newShopHarness(t)
	req := httptest.NewRequest(http.MethodGet, salesBotWebhookPath+"?app=miniapp", nil)
	req.Host = "panel.rmd.ir"
	w := httptest.NewRecorder()
	h.ws.BuildHandler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("miniapp page = %d", w.Code)
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors https://web.telegram.org") {
		t.Errorf("miniapp CSP = %q", csp)
	}
	if w.Header().Get("X-Frame-Options") != "" {
		t.Error("miniapp page still frame-denied")
	}
	body := w.Body.String()
	for _, want := range []string{"telegram-web-app.js", "init_data", "کیف پول", "تیکت"} {
		if !strings.Contains(body, want) {
			t.Errorf("miniapp page missing %q", want)
		}
	}
	if strings.Contains(body, "درگاه") || strings.Contains(body, "gateway") {
		t.Error("miniapp page leaks machinery wording")
	}
}

// initData verification: valid passes, tampered/stale/wrong-token fail.
func TestMiniAppInitDataVerification(t *testing.T) {
	token := "123456789:AAEtesttokenvalue1234567890abcd"
	now := time.Now()
	good := signInitData(t, token, 222, "buyer", now.Unix())
	user, err := verifyInitData(good, token, now)
	if err != nil || user.ID != 222 {
		t.Fatalf("valid initData rejected: %v %+v", err, user)
	}
	if _, err := verifyInitData(good, "999:WRONG", now); err == nil {
		t.Error("wrong-token initData accepted")
	}
	tampered := strings.Replace(good, "buyer", "admin", 1)
	if _, err := verifyInitData(tampered, token, now); err == nil {
		t.Error("tampered initData accepted")
	}
	stale := signInitData(t, token, 222, "buyer", now.Add(-48*time.Hour).Unix())
	if _, err := verifyInitData(stale, token, now); err == nil {
		t.Error("stale initData accepted")
	}
	if _, err := verifyInitData("", token, now); err == nil {
		t.Error("empty initData accepted")
	}
}

// Mini app end to end: rules gate, state, wallet buy, online top-up
// intent, gift, ticket — all through the API.
func TestMiniAppAPIEndToEnd(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		if strings.Contains(req.URL, "request.json") {
			return 200, map[string]any{"data": map[string]any{"authority": "A0003"}}, nil
		}
		return 200, map[string]any{"data": map[string]any{"message": "Verified", "ref_id": float64(5)}}, nil
	})
	h.seed(func(st *salesBotState) {
		st.Coupons["GIFT50"] = &salesCoupon{
			Code: "GIFT50", Kind: "gift", Value: 50000,
			MaxUses: 3, PerUserLimit: 1, Enabled: true, CreatedAt: 1,
		}
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "fa", WalletBalance: 120000}
	})
	init := h.initData(222, "buyer")

	// Bad initData is refused before anything else.
	bad := h.miniAPI(t, map[string]any{"init_data": "hash=deadbeef", "action": "me"})
	if bad["_status"] != float64(http.StatusForbidden) {
		t.Errorf("bad initData status = %v", bad["_status"])
	}
	// Rules gate: buy before acceptance is refused with the rules.
	res := h.miniAPI(t, map[string]any{
		"init_data": init, "action": "buy", "plan_id": "gaming-30", "pay_method": "wallet"})
	if res["error"] != "rules_required" {
		t.Fatalf("buy before rules = %v", res)
	}
	res = h.miniAPI(t, map[string]any{"init_data": init, "action": "accept_rules"})
	if res["ok"] != true {
		t.Fatalf("accept_rules = %v", res)
	}
	state, _ := res["state"].(map[string]any)
	if state["balance"] != float64(120000) {
		t.Errorf("state balance = %v", state["balance"])
	}
	if plans, _ := state["plans"].([]any); len(plans) != 1 {
		t.Errorf("state plans = %v", state["plans"])
	}
	if gws, _ := state["online"].([]any); len(gws) != 1 {
		t.Errorf("state online = %v", state["online"])
	}

	// Gift tops the wallet to 170k, then wallet buy provisions.
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "gift", "coupon_code": "GIFT50"})
	if res["ok"] != true || res["balance"] != float64(170000) {
		t.Fatalf("gift = %v", res)
	}
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "buy", "plan_id": "gaming-30", "pay_method": "wallet"})
	if res["ok"] != true || res["status"] != "approved" {
		t.Fatalf("wallet buy = %v", res)
	}
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 1 {
		t.Fatalf("clients after miniapp buy = %d", len(clients))
	}
	if got := h.user(222).WalletBalance; got != 20000 {
		t.Errorf("balance after miniapp buy = %d, want 20000", got)
	}

	// Online top-up intent returns a pay URL; callback credits.
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "topup", "amount": 80000,
		"pay_method": "online", "online_id": "zarinpal"})
	if res["ok"] != true || !strings.Contains(fmt.Sprint(res["pay_url"]), "StartPay/A0003") {
		t.Fatalf("online topup = %v", res)
	}
	orderID, _ := res["order_id"].(string)
	h.callback("gw=zarinpal&order=" + orderID + "&Authority=A0003&Status=OK")
	if got := h.user(222).WalletBalance; got != 100000 {
		t.Errorf("balance after online topup = %d, want 100000", got)
	}

	// Renew the subscription with the wallet through the API.
	st := h.ws.loadSalesBotState()
	var clientID string
	for id := range st.Subscriptions {
		clientID = id
	}
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "renew", "plan_id": "gaming-30",
		"client_id": clientID, "pay_method": "wallet"})
	// Balance is 100k < 150k: refused cleanly, nothing charged.
	if res["ok"] == true {
		t.Fatalf("renew with low balance succeeded: %v", res)
	}
	if got := h.user(222).WalletBalance; got != 100000 {
		t.Errorf("failed renew charged wallet: %d", got)
	}

	// Ticket through the API reaches the admin.
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "ticket_create", "text": "miniapp ticket"})
	if res["ok"] != true {
		t.Fatalf("ticket_create = %v", res)
	}
	if h.fake.callbackDataIn(111, "adm:ticket:") == "" {
		t.Error("admin not notified of miniapp ticket")
	}
	// Another user's state never leaks into this one.
	other := h.miniAPI(t, map[string]any{
		"init_data": h.initData(777, "other"), "action": "me"})
	ostate, _ := other["state"].(map[string]any)
	if ostate["balance"] != float64(0) {
		t.Errorf("other user balance = %v", ostate["balance"])
	}
	if subs, _ := ostate["subs"].([]any); len(subs) != 0 {
		t.Errorf("other user sees subs: %v", subs)
	}
}
