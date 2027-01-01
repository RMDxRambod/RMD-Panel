package web

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 79 (server panel / API): one node online verdict, the
// manual-approve guard for unpaid online orders, honest mini-app
// session save failures, and uniform API-doc examples.

// The public node/gateway views used a heartbeat-only online
// approximation: a pending/rejected/degraded node heartbeating
// read "online" there while the main view said otherwise. All
// surfaces now share gatewayOnlineStatus.
func TestR79NodeOnlineVerdictUnified(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	cases := []struct {
		name       string
		mutate     func(g *database.Gateway)
		wantOnline bool
		wantStatus string
	}{
		{"serving", func(g *database.Gateway) {
			g.LastReportedStatus = "serving"
		}, true, "online"},
		{"health serving, stale state offline", func(g *database.Gateway) {
			g.LastReportedStatus = "offline"
			g.LastHealthStatus = "serving"
		}, true, "online"},
		{"pending approval heartbeating", func(g *database.Gateway) {
			g.ApprovalStatus = database.GatewayPendingApproval
			g.LastReportedStatus = "serving"
		}, false, "offline"},
		{"rejected heartbeating", func(g *database.Gateway) {
			g.ApprovalStatus = database.GatewayRejected
			g.LastReportedStatus = "serving"
		}, false, "offline"},
		{"degraded heartbeating", func(g *database.Gateway) {
			g.LastReportedStatus = "degraded"
		}, false, "degraded"},
		{"health error heartbeating", func(g *database.Gateway) {
			g.LastReportedStatus = "offline"
			g.LastHealthStatus = "error"
		}, false, "degraded"},
		{"stale heartbeat", func(g *database.Gateway) {
			g.LastReportedStatus = "serving"
			g.LastHeartbeatAt = now - nodeOnlineWindowSeconds - 60
		}, false, "offline"},
		{"never joined", func(g *database.Gateway) {
			g.LastHeartbeatAt = 0
		}, false, "pending_join"},
		{"disabled degraded", func(g *database.Gateway) {
			g.Enabled = false
			g.LastReportedStatus = "degraded"
		}, false, "disabled"},
	}
	for _, tc := range cases {
		g := &database.Gateway{
			ID: "gw-r79", Name: "r79", Enabled: true,
			ApprovalStatus:  database.GatewayApproved,
			LastHeartbeatAt: now,
		}
		tc.mutate(g)
		main := ws.viewGateway(g, now)
		if main.Online != tc.wantOnline || main.Status != tc.wantStatus {
			t.Errorf("%s: main view = online=%v status=%q, want %v/%q",
				tc.name, main.Online, main.Status, tc.wantOnline, tc.wantStatus)
		}
		node := ws.nodeView(database.LogicalNode{ID: "n-r79", GatewayID: g.ID}, g, now)
		if node["online"] != tc.wantOnline || node["status"] != tc.wantStatus {
			t.Errorf("%s: public node view = online=%v status=%v, want %v/%q",
				tc.name, node["online"], node["status"], tc.wantOnline, tc.wantStatus)
		}
		gw := pubGatewayView(ws, g, now, 1)
		if gw["online"] != tc.wantOnline || gw["status"] != tc.wantStatus {
			t.Errorf("%s: public gateway view = online=%v status=%v, want %v/%q",
				tc.name, gw["online"], gw["status"], tc.wantOnline, tc.wantStatus)
		}
	}
}

// Manual approval of an unpaid online order ran under a synthetic
// main-admin identity, so an extra panel admin (and, by the same
// path, a reseller or scoped key) could mint the credit with no
// payment. Only the primary admin keeps that rescue; card receipt
// review stays open to the extra admin.
func TestR79OrderDecidePrimaryGuard(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		if st.Users == nil {
			st.Users = map[string]*salesBotUser{}
		}
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer"}
		if st.Orders == nil {
			st.Orders = map[string]*salesBotOrder{}
		}
		st.Orders["ord-online"] = &salesBotOrder{
			ID: "ord-online", Kind: "topup", TelegramUserID: 222,
			Price: 100000, PayMethod: "online", Status: "awaiting_payment",
			CreatedAt: now, UpdatedAt: now,
		}
		st.Orders["ord-online2"] = &salesBotOrder{
			ID: "ord-online2", Kind: "topup", TelegramUserID: 222,
			Price: 100000, PayMethod: "online", Status: "awaiting_payment",
			CreatedAt: now, UpdatedAt: now,
		}
		st.Orders["ord-card"] = &salesBotOrder{
			ID: "ord-card", Kind: "topup", TelegramUserID: 222,
			Price: 50000, PayMethod: "card", Status: "pending",
			CreatedAt: now, UpdatedAt: now,
		}
	})
	handler := h.ws.buildAdminHandler()
	primaryTok := mtAdminToken(t, handler)
	w := postJSON(t, handler, "/api/admins",
		`{"username":"extra1","password":"Zx7-quiet-lantern-extra","role":"admin","current_password":"`+testAdminPassword+`"}`, primaryTok)
	if w.Code != http.StatusCreated {
		t.Fatalf("create extra admin = %d %s", w.Code, w.Body.String())
	}
	extraTok, _ := decodeBody(t, login(t, handler, "extra1", "Zx7-quiet-lantern-extra"))["token"].(string)
	if extraTok == "" {
		t.Fatal("extra admin login failed")
	}
	decide := func(tok, id string) int {
		body := fmt.Sprintf(`{"action":"order_decide","data":{"id":%q,"action":"approve"}}`, id)
		return postJSON(t, handler, "/api/sales-panel", body, tok).Code
	}
	// Extra admin: unpaid online refused, order and wallet untouched.
	if code := decide(extraTok, "ord-online"); code != http.StatusForbidden {
		t.Fatalf("extra admin approve online = %d, want 403", code)
	}
	st := h.ws.loadSalesBotState()
	if st.Orders["ord-online"].Status != "awaiting_payment" ||
		st.Users["222"].WalletBalance != 0 {
		t.Fatalf("refused approve moved money: status=%q wallet=%d",
			st.Orders["ord-online"].Status, st.Users["222"].WalletBalance)
	}
	// Extra admin: card receipt review still works.
	if code := decide(extraTok, "ord-card"); code != http.StatusOK {
		t.Fatalf("extra admin approve card = %d, want 200", code)
	}
	st = h.ws.loadSalesBotState()
	if st.Orders["ord-card"].Status != "approved" ||
		st.Users["222"].WalletBalance != 50000 {
		t.Fatalf("card approve = status=%q wallet=%d, want approved/50000",
			st.Orders["ord-card"].Status, st.Users["222"].WalletBalance)
	}
	// Primary admin: the manual-settle rescue still works.
	if code := decide(primaryTok, "ord-online2"); code != http.StatusOK {
		t.Fatalf("primary approve online = %d, want 200", code)
	}
	st = h.ws.loadSalesBotState()
	if st.Orders["ord-online2"].Status != "approved" ||
		st.Users["222"].WalletBalance != 150000 {
		t.Fatalf("primary online approve = status=%q wallet=%d, want approved/150000",
			st.Orders["ord-online2"].Status, st.Users["222"].WalletBalance)
	}
	// The non-HTTP entry points (reseller scope, scoped API key)
	// never set primaryAdmin: the same guard fires there.
	if _, err := panelDo(t, h.ws, "order_decide",
		map[string]any{"id": "ord-online", "action": "approve"}); err == nil {
		t.Fatal("non-primary salesPanelDo approve online succeeded")
	} else if pe, ok := err.(*panelActionError); !ok || pe.status != http.StatusForbidden {
		t.Fatalf("non-primary approve err = %v, want 403 panel error", err)
	}
}

// A failed saveState while issuing a mini-app session was
// swallowed: the buyer got a session token that was never stored
// (and the one-time initData looked burned). The exchange now
// fails honestly and the same initData can be retried.
func TestR79MiniAppSessionSaveFailure(t *testing.T) {
	h := newShopHarness(t)
	orig := saveMiniAppExchangeState
	saveMiniAppExchangeState = func(rt *salesBotRuntime) error {
		return errors.New("injected save failure")
	}
	t.Cleanup(func() { saveMiniAppExchangeState = orig })

	init := h.initData(333, "buyer3")
	out := h.miniAPI(t, map[string]any{"action": "me", "init_data": init})
	if out["_status"] != float64(http.StatusServiceUnavailable) ||
		out["ok"] != false || out["error"] != "state_unavailable" {
		t.Fatalf("save failure response = %v, want 503 state_unavailable", out)
	}
	if sess, _ := out["session_token"].(string); sess != "" {
		t.Fatal("unpersisted session token handed out")
	}
	// Nothing was stored: no session, initData not burned.
	st := h.ws.loadSalesBotState()
	if len(st.MiniAppSessions) != 0 || len(st.MiniAppInitSeen) != 0 {
		t.Fatalf("failed exchange left state: sessions=%d seen=%d",
			len(st.MiniAppSessions), len(st.MiniAppInitSeen))
	}
	// Retry with the same initData once saving works again.
	saveMiniAppExchangeState = orig
	out = h.miniAPI(t, map[string]any{"action": "me", "init_data": init})
	if out["_status"] != float64(http.StatusOK) || out["ok"] != true {
		t.Fatalf("retry after save failure = %v, want 200 ok", out)
	}
	if sess, _ := out["session_token"].(string); sess == "" {
		t.Fatal("retry issued no session token")
	}
}

// docs/API.md examples must all carry the random panel port and
// admin path placeholders (subscriber /sub/ + /ip/ links are the
// root exception), never the old fixed 8080 form.
func TestR79APIDocExamplesUniform(t *testing.T) {
	raw, err := os.ReadFile("../../docs/API.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, banned := range []string{"8080", "YOUR_SERVER_IP", "dns.example.com"} {
		if strings.Contains(doc, banned) {
			t.Errorf("docs/API.md still contains %q", banned)
		}
	}
	if n := strings.Count(doc, "<panel-port>"); n < 20 {
		t.Errorf("docs/API.md <panel-port> placeholders = %d, want >= 20", n)
	}
	for _, line := range strings.Split(doc, "\n") {
		if strings.Contains(line, "127.0.0.1:") &&
			!strings.Contains(line, "127.0.0.1:<panel-port>/<admin-path>") {
			t.Errorf("loopback example without panel-port/admin-path: %s", line)
		}
		if strings.Contains(line, "curl") && strings.Contains(line, "/api/") &&
			!strings.Contains(line, "<panel-port>/<admin-path>/api/") {
			t.Errorf("curl example without panel-port/admin-path: %s", line)
		}
	}
}
