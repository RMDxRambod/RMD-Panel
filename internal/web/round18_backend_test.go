package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// Round 18: usableNodeIP rejects private/LAN/link-local/CGNAT/
// loopback/hostname/public-resolver; accepts routable addresses.
func TestRound18UsableNodeIP(t *testing.T) {
	for _, bad := range []string{
		"10.0.0.5", "172.16.0.5", "172.31.255.1", "192.168.1.1",
		"169.254.1.1", "100.64.0.1", "100.127.255.1", "127.0.0.1",
		"0.0.0.0", "0.1.2.3", "dns.example.com", "localhost",
		"1.1.1.1", "8.8.8.8", "9.9.9.9", "::1", "fe80::1", "fd00::1", "",
	} {
		if got := usableNodeIP(bad); got != "" {
			t.Errorf("usableNodeIP(%q) = %q, want empty", bad, got)
		}
	}
	for _, good := range []string{"203.0.113.10", "198.51.100.7", "45.90.1.2"} {
		if got := usableNodeIP(good); got != good {
			t.Errorf("usableNodeIP(%q) = %q", good, got)
		}
	}
}

func r18Gateway(id, owner, ip, alt string) database.Gateway {
	return database.Gateway{ID: id, Name: id, OwnerResellerID: owner,
		ServerIP: ip, LastReportedIP: alt, Enabled: true,
		ApprovalStatus: "approved", CreatedAt: 1, UpdatedAt: 1}
}

// Round 18 Go1/Go3/Go9: Secondary is the serving node's alternate
// or a repeat of Primary; master IP never leaks to own-node
// clients; disabled/unapproved/logical-disabled nodes and
// other-owner nodes advertise nothing.
func TestRound18DNSPairMatrix(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.settings.PublicIP = "203.0.113.99" // master
	own := mtCreateReseller(t, ws, "r18own", database.NodeModeOwn, "manual", 10)
	other := mtCreateReseller(t, ws, "r18other", database.NodeModeOwn, "manual", 10)
	masterMode := mtCreateReseller(t, ws, "r18mm", database.NodeModeMaster, "manual", 10)
	gws := []database.Gateway{
		r18Gateway("gw-own", own.ID, "203.0.113.10", "203.0.113.11"),
		r18Gateway("gw-other", other.ID, "203.0.113.20", ""),
		r18Gateway("gw-master", "", "203.0.113.30", ""),
		r18Gateway("gw-off", own.ID, "203.0.113.40", ""),
		r18Gateway("gw-pend", own.ID, "203.0.113.50", ""),
		r18Gateway("gw-logoff", own.ID, "203.0.113.60", ""),
	}
	gws[3].Enabled = false
	gws[4].ApprovalStatus = "pending"
	for _, g := range gws {
		if err := ws.db.SaveGateway(g); err != nil {
			t.Fatal(err)
		}
	}
	nodes := []database.LogicalNode{
		{ID: "n-own", GatewayID: "gw-own", TenantID: "tenant-n-own", Enabled: true},
		{ID: "n-other", GatewayID: "gw-other", TenantID: "tenant-n-other", Enabled: true},
		{ID: "n-master", GatewayID: "gw-master", TenantID: "tenant-n-master", Enabled: true},
		{ID: "n-off", GatewayID: "gw-off", TenantID: "tenant-n-off", Enabled: true},
		{ID: "n-pend", GatewayID: "gw-pend", TenantID: "tenant-n-pend", Enabled: true},
		{ID: "n-logoff", GatewayID: "gw-logoff", TenantID: "tenant-n-logoff", Enabled: false},
	}
	for _, n := range nodes {
		if err := ws.db.SaveLogicalNode(n); err != nil {
			t.Fatal(err)
		}
	}
	cl := func(owner, node string) *database.Client {
		return &database.Client{ID: "c", OwnerResellerID: owner, NodeID: node}
	}
	cases := []struct {
		name         string
		client       *database.Client
		wantP, wantS string
	}{
		{"own serving node alternate", cl(own.ID, "n-own"), "203.0.113.10", "203.0.113.11"},
		{"own no node no master leak", cl(own.ID, ""), "", ""},
		{"own on other reseller node", cl(own.ID, "n-other"), "", ""},
		{"own on master node", cl(own.ID, "n-master"), "", ""},
		{"disabled gateway", cl(own.ID, "n-off"), "", ""},
		{"unapproved gateway", cl(own.ID, "n-pend"), "", ""},
		{"logical disabled", cl(own.ID, "n-logoff"), "", ""},
		{"master client master node", cl("", "n-master"), "203.0.113.30", "203.0.113.30"},
		{"master client no node fallback", cl("", ""), "203.0.113.99", "203.0.113.99"},
		{"master-mode on master node", cl(masterMode.ID, "n-master"), "203.0.113.30", "203.0.113.30"},
		{"master-mode on own node", cl(masterMode.ID, "n-own"), "", ""},
		{"unknown reseller fail closed", cl("ghost", "n-own"), "", ""},
	}
	for _, tc := range cases {
		p, s := ws.dnsPairForClient(tc.client, ws.settings.PublicIP)
		if p != tc.wantP || s != tc.wantS {
			t.Errorf("%s: got (%q,%q) want (%q,%q)", tc.name, p, s, tc.wantP, tc.wantS)
		}
	}
	// Loopback/hostname master fallback advertises nothing.
	ws.settings.PublicIP = "127.0.0.1"
	if p, s := ws.dnsPairForClient(cl("", ""), ws.settings.PublicIP); p != "" || s != "" {
		t.Errorf("loopback fallback leaked (%q,%q)", p, s)
	}
	ws.settings.PublicIP = "panel.example.com"
	if p, s := ws.dnsPairForClient(cl("", ""), ws.settings.PublicIP); p != "" || s != "" {
		t.Errorf("hostname fallback leaked (%q,%q)", p, s)
	}
}

// Round 18 Go2: gateway creation validates ServerIP.
func TestRound18CreateGatewayValidatesServerIP(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	for _, bad := range []string{"192.168.1.5", "100.64.0.9", "169.254.0.9", "dns.example.com", "1.1.1.1", "127.0.0.1"} {
		if _, _, err := ws.createGateway(gatewayInput{Name: "x", ServerIP: bad}, "", now); err == nil {
			t.Errorf("createGateway ServerIP %q accepted", bad)
		}
	}
	g, _, err := ws.createGateway(gatewayInput{Name: "ok", ServerIP: "203.0.113.70"}, "", now)
	if err != nil || g == nil || g.ServerIP != "203.0.113.70" {
		t.Fatalf("valid ServerIP rejected: g=%+v err=%v", g, err)
	}
}

// r18ServingNode gives an own-mode reseller an enabled+approved
// serving node so paid-sale tests pass the round-18 no-node gate.
func r18ServingNode(t *testing.T, ws *WebServer, resellerID string) {
	t.Helper()
	g := r18Gateway("gw-r18-"+resellerID, resellerID, "203.0.113.90", "")
	if err := ws.db.SaveGateway(g); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveLogicalNode(database.LogicalNode{
		ID: "n-r18-" + resellerID, GatewayID: g.ID,
		TenantID: "tenant-r18-" + resellerID, Enabled: true}); err != nil {
		t.Fatal(err)
	}
}

// Round 18 Go4: own-mode reseller without a serving node cannot
// sell; no money moves, no order is created, warning is shown.
func TestRound18OwnModeNoNodeCannotSell(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	own := mtCreateReseller(t, ws, "r18shop", database.NodeModeOwn, "manual", 10)
	ws.salesScope = own.ID
	defer func() { ws.salesScope = "" }()
	rt := ws.newSalesBotRuntime(context.Background(), ws.loadSalesBot())
	plan := service.SalesPlan{ID: "gaming-30", ProfilePlan: "gaming", Days: 30, Price: 1000, Enabled: true}
	u := rt.walletUser(4242)
	u.Lang = "fa"
	u.WalletBalance = 500000
	_, _, _, err := rt.createPlanOrder(u, "new", plan, "", "", "wallet", "", "")
	if err == nil || err.Error() != "no_node" {
		t.Fatalf("createPlanOrder err = %v, want no_node", err)
	}
	if !strings.Contains(checkoutErrText("fa", "no_node"), "اول نود بزن") {
		t.Fatal("no_node text missing warning")
	}
	if u.WalletBalance != 500000 {
		t.Fatalf("wallet moved: %d", u.WalletBalance)
	}
	if len(rt.state.Orders) != 0 {
		t.Fatalf("order created despite gate: %d", len(rt.state.Orders))
	}
	if !ws.ownNodeMissing() {
		t.Fatal("ownNodeMissing false without node")
	}
	g := r18Gateway("gw-shop", own.ID, "203.0.113.80", "")
	if err := ws.db.SaveGateway(g); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveLogicalNode(database.LogicalNode{ID: "n-shop", GatewayID: g.ID, TenantID: "tenant-n-shop", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if ws.ownNodeMissing() {
		t.Fatal("ownNodeMissing true with serving node")
	}
}

// Round 18 Go5: effect retry only on explicit effect refusal.
func TestRound18EffectRetryOnlyOnRefusal(t *testing.T) {
	if !effectRefused(&telegramError{status: 400, msg: "Bad Request: message effect is not available"}) {
		t.Fatal("explicit effect refusal not detected")
	}
	for _, e := range []error{
		&telegramError{status: 429, msg: "Too Many Requests: retry after 5"},
		&telegramError{status: 400, msg: "Bad Request: chat not found"},
		&telegramError{status: 500, msg: "Internal Server Error: effect"},
	} {
		if effectRefused(e) {
			t.Fatalf("effectRefused(%v) = true", e)
		}
	}
}

// Round 18 Go6: all five reaction sections map from commands and
// callbacks; unknown sections are sanitized away.
func TestRound18ReactionSections(t *testing.T) {
	cmds := map[string]string{
		"/start": "start", "/buy": "buy", "/mysubs": "mysubs",
		"/wallet": "wallet", "/support": "support", "hello": "message",
	}
	for cmd, want := range cmds {
		if got := reactionSectionForCommand(cmd); got != want {
			t.Errorf("command %q -> %q want %q", cmd, got, want)
		}
	}
	cbs := map[string]string{
		"menu:main": "start", "menu:buy": "buy", "menu:subs": "mysubs",
		"menu:wallet": "wallet", "menu:support": "support",
	}
	for cb, want := range cbs {
		if got := reactionSectionForCallback(cb); got != want {
			t.Errorf("callback %q -> %q want %q", cb, got, want)
		}
	}
	got := sanitizeReactions(map[string]string{"start": "🔥", "bogus": "🔥"})
	if len(got) != 1 || got["start"] != "🔥" {
		t.Fatalf("sanitizeReactions = %v", got)
	}
}

// Round 18 Go7: reseller settings save failure surfaces as 500,
// never a false success.
func TestRound18ResellerSettingsSaveError(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	own := mtCreateReseller(t, ws, "r18save", database.NodeModeOwn, "manual", 10)
	// Corrupt the scoped bot state so the effects load fails.
	if err := ws.db.SetSetting(salesBotStateKey(own.ID), "{not-json"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, "/reseller/settings",
		strings.NewReader(`{"bot_message_effects":{"start":"5104841245755180586"}}`))
	rec := httptest.NewRecorder()
	ws.handleResellerSettings(rec, req, own)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d body=%s, want 500", rec.Code, rec.Body.String())
	}
}

// Round 18 Go9 + فرانت8: portal with loopback public IP shows no
// plain-DNS copy card; mini-app page carries Primary/Secondary
// copy buttons; catalogue carries English names.
func TestRound18PortalAndCatalogue(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.settings.PublicIP = "127.0.0.1"
	if got := ws.serverDNSForDisplay(httptest.NewRequest(http.MethodGet, "/", nil)); got != "" {
		t.Fatalf("serverDNSForDisplay = %q, want empty", got)
	}
	for _, e := range telegramEffects {
		if e.EN == "" {
			t.Fatalf("effect %s missing EN name", e.ID)
		}
	}
	for _, r := range telegramReactions {
		if r.EN == "" {
			t.Fatalf("reaction %s missing EN name", r.Emoji)
		}
	}
	if len(effectCategoryLabelsEN) != len(effectCategoryLabels) {
		t.Fatal("category EN labels incomplete")
	}
}

// Round 18 frontend statics: Guide primary source + Secondary in
// tabs, picker pinning/English/search, reseller portal pinning.
func TestRound18FrontendStatics(t *testing.T) {
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	guide := read("../../frontend/src/pages/Guide.tsx")
	if !strings.Contains(guide, "cfg.dns_primary") || strings.Contains(guide, "cfg.server?.public_ip") {
		t.Fatal("Guide primary not from dns_primary")
	}
	if strings.Count(guide, "'ip2'") < 7 {
		t.Fatal("Guide tabs missing Secondary")
	}
	picker := read("../../frontend/src/pages/BotWebPanel.tsx")
	for _, want := range []string{"current selection stays visible", "!visible.some", "onSearch", "aria-label"} {
		if !strings.Contains(picker, want) {
			t.Fatalf("BotWebPanel missing %s", want)
		}
	}
	portal := read("reseller_portal.go")
	for _, want := range []string{"fxPinned", "fxPreviewUpdate", "categories_en", "preventDefault"} {
		if !strings.Contains(portal, want) {
			t.Fatalf("reseller portal missing %s", want)
		}
	}
	mini := read("sales_miniapp_page.go")
	if !strings.Contains(mini, "data-copy-dns") || !strings.Contains(mini, "copyPrimary") || !strings.Contains(mini, "copySecondary") {
		t.Fatal("mini-app copy buttons missing")
	}
}
