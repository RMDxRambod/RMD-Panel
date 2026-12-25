package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"whiteprivatedns/internal/database"
)

// Customer bugs 2026-12-25 (22:19–22:23): registration secret never
// handed over, forced-join dead-end, card receipt invisible, panel
// login link 404. Regression tests for all four fixes.

// --- bug 1/2: registration secret -------------------------------------------

func TestRegisterSecretIssuedDeliveredAndPortalRescue(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.BuildHandler()

	client, err := ws.clients.CreateClient("Buyer", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	if client.RegisterSecret == "" {
		t.Fatal("new client has no registration secret")
	}

	// Delivery card + My-subscriptions card show link AND secret.
	rt := &salesBotRuntime{ws: ws, ctx: context.Background(),
		state: &salesBotState{}, now: 1700000000}
	rt.state.Shop.ensure()
	text, _ := rt.deliveryText("fa", "sub_ready", "gaming", 0, 30, 50, nil, client)
	if !strings.Contains(text, client.RegisterSecret) || !strings.Contains(text, "/sub/") {
		t.Fatalf("delivery card missing link or secret:\n%s", text)
	}
	card := rt.subscriptionCard("fa", nil, client)
	if !strings.Contains(card, client.RegisterSecret) {
		t.Fatalf("subscription card missing secret:\n%s", card)
	}

	post := func(token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/ip/"+token, strings.NewReader(body))
		req.RemoteAddr = "203.0.113.10:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	// Empty secret: clear Persian reason, never the ambiguous line.
	w := post(client.Token, `{"secret":"","ip":"203.0.113.10"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "secret_empty") ||
		!strings.Contains(w.Body.String(), "از فروشنده بگیرید") ||
		strings.Contains(w.Body.String(), "رمز و آدرس را بررسی کنید") {
		t.Fatalf("empty secret = %d %s", w.Code, w.Body.String())
	}
	// Correct secret registers the IP.
	w = post(client.Token, fmt.Sprintf(`{"secret":%q,"ip":"203.0.113.10"}`, client.RegisterSecret))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"success":true`) {
		t.Fatalf("register IP = %d %s", w.Code, w.Body.String())
	}

	// Legacy client with NO secret (pre-fix record / old backup):
	// first portal attempt issues one, says so clearly, does NOT
	// claim the IP was registered; then the issued secret works.
	legacy := &database.Client{
		ID: "legacy-1", Name: "Legacy", Token: "legacy-token-123",
		Enabled: true, ProfilePlan: "gaming",
	}
	if err := db.SaveClient(*legacy); err != nil {
		t.Fatal(err)
	}
	ws.clients.Reload() // restore/import path: backfill on reload
	w = post(legacy.Token, `{"secret":"anything","ip":"203.0.113.11"}`)
	if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), `"success":true`) {
		t.Fatalf("legacy wrong secret = %d %s", w.Code, w.Body.String())
	}
	issued, err := ws.clients.RegisterSecretFor(legacy.ID)
	if err != nil || issued == "" {
		t.Fatalf("issued secret = %q err=%v", issued, err)
	}
	// Idempotent: asking again never rotates it.
	again, _ := ws.clients.RegisterSecretFor(legacy.ID)
	if again != issued {
		t.Fatal("EnsureRegisterSecret rotated an existing secret")
	}
	w = post(legacy.Token, fmt.Sprintf(`{"secret":%q,"ip":"203.0.113.11"}`, issued))
	if w.Code != http.StatusOK {
		t.Fatalf("legacy register with issued secret = %d %s", w.Code, w.Body.String())
	}
	// Public portal data must not leak the secret.
	req := httptest.NewRequest(http.MethodGet, "/api/sub/"+client.Token, nil)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req)
	if strings.Contains(w2.Body.String(), client.RegisterSecret) {
		t.Fatal("public portal API leaked the registration secret")
	}
}

// --- bug 3: forced join ------------------------------------------------------

type joinFake struct {
	mu       sync.Mutex
	status   string
	isMember *bool
	errDesc  string
	sent     []map[string]any
	chatIDs  []any
}

func (f *joinFake) server(t *testing.T, ws *WebServer) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/bot")
		i := strings.LastIndex(rest, "/")
		method := rest[i+1:]
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch method {
		case "getMe":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true,
				"result": map[string]any{"id": 4242, "username": "bot"}})
		case "getChatMember":
			f.chatIDs = append(f.chatIDs, payload["chat_id"])
			if f.errDesc != "" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "description": f.errDesc})
				return
			}
			res := map[string]any{"status": f.status}
			if f.isMember != nil {
				res["is_member"] = *f.isMember
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": res})
		default:
			f.sent = append(f.sent, payload)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		}
	}))
	t.Cleanup(srv.Close)
	ws.telegramAPIBase = srv.URL
}

func joinRuntime(ws *WebServer, chat string) *salesBotRuntime {
	st := &salesBotState{Users: map[string]*salesBotUser{}, Orders: map[string]*salesBotOrder{}}
	st.Shop.ensure()
	st.Shop.JoinChannels = []salesJoinChannel{{Chat: chat, Title: "Chan"}}
	return &salesBotRuntime{ws: ws, ctx: context.Background(),
		bot: salesBotSettings{Token: "1:test"}, state: st, now: 1700000000}
}

func TestJoinGateStatusesAndErrors(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	yes, no := true, false
	cases := []struct {
		status   string
		isMember *bool
		member   bool
	}{
		{"creator", nil, true}, {"administrator", nil, true},
		{"member", nil, true}, {"restricted", &yes, true},
		{"restricted", &no, false}, {"restricted", nil, false},
		{"left", nil, false}, {"kicked", nil, false},
	}
	for i, tc := range cases {
		fake := &joinFake{status: tc.status, isMember: tc.isMember}
		fake.server(t, ws)
		rt := joinRuntime(ws, "https://t.me/MyChannel")
		res := rt.checkChannelMember("https://t.me/MyChannel", int64(1000+i))
		if res.checkFailed || res.member != tc.member {
			t.Errorf("status %s is_member=%v: %+v, want member=%v", tc.status, tc.isMember, res, tc.member)
		}
		if len(fake.chatIDs) == 0 || fake.chatIDs[0] != "@MyChannel" {
			t.Errorf("chat_id sent = %v, want @MyChannel", fake.chatIDs)
		}
	}
	// Reference normalisation.
	for in, want := range map[string]string{
		"@name1": "@name1", "name1": "@name1", "t.me/name1": "@name1",
		"https://telegram.me/name1": "@name1", "-1001234567890": "-1001234567890",
		"1234567890": "-1001234567890",
	} {
		got, err := normalizeJoinChat(in)
		if err != nil || got != want {
			t.Errorf("normalizeJoinChat(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"https://t.me/+AbCdEf", "t.me/joinchat/xyz", "", "ab"} {
		if _, err := normalizeJoinChat(in); err == nil {
			t.Errorf("normalizeJoinChat(%q) accepted, want error", in)
		}
	}
	// API error = checkFailed with a reason, never "not a member";
	// the gate shows Persian cause + continue, and the continue
	// grant is server-side (forged callback without grant fails).
	fake := &joinFake{errDesc: "Bad Request: chat not found"}
	fake.server(t, ws)
	rt := joinRuntime(ws, "@gonechannel")
	if rt.joinGateOK(222, "fa", 222, "menu:trial") {
		t.Fatal("gate passed while check failed")
	}
	if len(fake.sent) == 0 {
		t.Fatal("no join-failure screen sent")
	}
	text, _ := fake.sent[len(fake.sent)-1]["text"].(string)
	if !strings.Contains(text, "پیدا نشد") || !strings.Contains(text, "فروشنده") {
		t.Fatalf("failure screen not clear Persian:\n%s", text)
	}
	if !consumeJoinBypass(rt.bot.Token, 222, "menu:trial") {
		t.Fatal("continue grant not issued after genuine check failure")
	}
	if consumeJoinBypass(rt.bot.Token, 222, "menu:trial") {
		t.Fatal("continue grant reusable/forged")
	}
	// Definite non-member: join screen, retry returns to origin, no grant.
	fake2 := &joinFake{status: "left"}
	fake2.server(t, ws)
	rt2 := joinRuntime(ws, "@channame")
	if rt2.joinGateOK(333, "fa", 333, "menu:panel") {
		t.Fatal("gate passed for non-member")
	}
	if consumeJoinBypass(rt2.bot.Token, 333, "menu:panel") {
		t.Fatal("non-member received a continue grant")
	}
	raw, _ := json.Marshal(fake2.sent)
	if !strings.Contains(string(raw), "menu:panel") || strings.Contains(string(raw), "join:continue") {
		t.Fatalf("non-member screen wrong buttons: %s", raw)
	}
	// Member passes immediately (the reported bug).
	fake3 := &joinFake{status: "member"}
	fake3.server(t, ws)
	rt3 := joinRuntime(ws, "@channame")
	if !rt3.joinGateOK(444, "fa", 444, "menu:buy") {
		t.Fatal("member blocked by join gate")
	}
	// Panel-side test: bot merely member (not admin) is refused clearly.
	fake4 := &joinFake{status: "member"}
	fake4.server(t, ws)
	rt4 := joinRuntime(ws, "@channame")
	if ok, detail := rt4.testJoinChannel(salesJoinChannel{Chat: "@channame"}); ok ||
		!strings.Contains(detail, "ادمین نیست") {
		t.Fatalf("testJoinChannel member-not-admin = %v %q", ok, detail)
	}
}

// --- bug 4: card receipt -----------------------------------------------------

func TestTopupReceiptPhotoReachesAdminPanelAndCredits(t *testing.T) {
	h := newShopHarness(t)
	// Replace the fake with one that also serves getFile + file bytes
	// and records sendPhoto.
	var mu sync.Mutex
	var photoCalls []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/file/bot") {
			_, _ = w.Write([]byte("\xff\xd8\xff\xe0receipt-jpeg"))
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/bot")
		i := strings.LastIndex(rest, "/")
		method := rest[i+1:]
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		mu.Lock()
		h.fake.calls = append(h.fake.calls, fakeTGCall{method: method, payload: payload})
		if method == "sendPhoto" {
			photoCalls = append(photoCalls, payload)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch method {
		case "getMe":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true,
				"result": map[string]any{"id": 4242, "username": "bot"}})
		case "getFile":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true,
				"result": map[string]any{"file_path": "photos/receipt.jpg"}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		}
	}))
	t.Cleanup(srv.Close)
	h.ws.telegramAPIBase = srv.URL

	h.accept(222, "buyer")
	h.cb(222, "buyer", "menu:wallet")
	h.cb(222, "buyer", "wallet:topup")
	h.cb(222, "buyer", "topup:amount:200000")
	h.cb(222, "buyer", "topup:card")
	// Buyer sends the fish as a photo.
	h.next++
	photoUpdate := fmt.Sprintf(`{"update_id":%d,"message":{"message_id":%d,"from":{"id":222,"username":"buyer","first_name":"Ali"},"chat":{"id":222,"type":"private"},"photo":[{"file_id":"fish-file-1"}]}}`,
		h.next, h.next)
	sbWebhook(t, h.ws, h.secret, photoUpdate)

	st := h.ws.loadSalesBotState()
	var order *salesBotOrder
	for _, o := range st.Orders {
		if o.Kind == "topup" {
			order = o
		}
	}
	if order == nil || order.Status != "pending" || order.ReceiptFileID != "fish-file-1" {
		t.Fatalf("topup order with receipt = %+v", order)
	}
	// Admin got the photo itself (not only a button) + approve button.
	mu.Lock()
	photos := append([]map[string]any(nil), photoCalls...)
	mu.Unlock()
	foundPhoto := false
	for _, p := range photos {
		if p["photo"] == "fish-file-1" {
			foundPhoto = true
		}
	}
	if !foundPhoto {
		t.Fatalf("admin never received receipt photo; sendPhoto calls=%v", photos)
	}
	approve := h.fake.callbackDataIn(111, "order:approve:")
	if approve == "" {
		approve = h.fake.callbackDataIn(999, "order:approve:")
	}
	if approve == "" {
		t.Fatal("admin approve button missing")
	}
	if h.fake.callbackDataIn(111, "order:receipt:") == "" &&
		h.fake.callbackDataIn(999, "order:receipt:") == "" {
		t.Fatal("admin receipt-view button missing")
	}
	// Web panel queue shows the order with its receipt, and the
	// receipt proxy streams the photo bytes.
	view := h.ws.salesPanelView()
	orders, _ := view["orders"].([]*salesBotOrder)
	seen := false
	for _, o := range orders {
		if o.ID == order.ID && o.ReceiptFileID == "fish-file-1" {
			seen = true
		}
	}
	if !seen {
		t.Fatal("web panel orders do not show the receipt")
	}
	req := httptest.NewRequest(http.MethodGet, "/api/sales-panel/receipt?order="+order.ID, nil)
	w := httptest.NewRecorder()
	h.ws.handleSalesPanelReceipt(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "receipt-jpeg") {
		t.Fatalf("receipt proxy = %d %q", w.Code, w.Body.String())
	}
	// Unknown order: clear 404, no bytes.
	req = httptest.NewRequest(http.MethodGet, "/api/sales-panel/receipt?order=nope", nil)
	w = httptest.NewRecorder()
	h.ws.handleSalesPanelReceipt(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown receipt = %d", w.Code)
	}
	// Approve credits exactly once.
	h.cb(111, "admin", approve)
	if got := h.user(222).WalletBalance; got != 200000 {
		t.Fatalf("balance after approval = %d, want 200000", got)
	}
	h.cb(111, "admin", approve)
	if got := h.user(222).WalletBalance; got != 200000 {
		t.Fatalf("double approval credited: %d", got)
	}
}

// --- bug 5: panel login link -------------------------------------------------

func TestResellerLoginSurfaceAndDeliveryLink(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.example.ir"
	ws.settings.WebPort = 443
	h := ws.BuildHandler()
	for _, path := range []string{"/reseller/login", "/reseller"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ورود به پنل") {
			t.Fatalf("GET %s = %d", path, w.Code)
		}
		if strings.Contains(w.Body.String(), ws.adminPath()) {
			t.Fatalf("GET %s leaks admin path", path)
		}
	}
	// Old delivered link redirects instead of 404.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/resellers", nil))
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/reseller/login" {
		t.Fatalf("GET /resellers = %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	// Subscriber listener (sales public origin may live there) too.
	w = httptest.NewRecorder()
	ws.subscriberSurface().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/reseller/login", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("subscriber surface /reseller/login = %d", w.Code)
	}
	// No admin route through the reseller API allowlist.
	for _, path := range []string{"/reseller/api/clients/../../settings", "/reseller/api/settings/bot", "/reseller/api/admin"} {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code == http.StatusOK {
			t.Fatalf("GET %s unexpectedly 200", path)
		}
	}
	// Delivery card names the real login address, never /resellers
	// and never the hidden admin path.
	reseller, err := ws.createReseller(resellerInput{
		Username: "buyerpanel", Password: "Buyer-pass-123", Name: "Buyer", BillingMode: database.BillingPayg,
	}, 1700000000)
	if err != nil {
		t.Fatal(err)
	}
	rt := &salesBotRuntime{ws: ws, ctx: context.Background(),
		state: &salesBotState{}, now: 1700000000}
	rt.state.Shop.ensure()
	text := rt.panelDeliveryText("fa", reseller, "")
	if !strings.Contains(text, "/reseller/login") || strings.Contains(text, "/resellers") ||
		strings.Contains(text, ws.adminPath()) {
		t.Fatalf("delivery card login link wrong:\n%s", text)
	}
}
