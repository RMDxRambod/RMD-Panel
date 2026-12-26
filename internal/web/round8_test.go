package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 8 (mini app): sub status was the raw enabled flag, so an
// enabled-but-expired / quota-spent sub read "active", and a
// lifetime sub showed the stale stored expiry. The backend now
// sends the effective status + lifetime + client expiry.
func TestRound8MiniAppEffectiveSubStatus(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now()
	mk := func(id string, enabled bool, expires time.Time, limitGB float64, used uint64) {
		t.Helper()
		if err := h.ws.db.SaveClient(database.Client{
			ID: id, UUID: database.GenerateUUID(), Name: id, Token: "tok-" + id,
			Enabled: enabled, ExpiresAt: expires, CreatedAt: now,
			TrafficLimitGB: limitGB, TrafficUsedBytes: used,
			RegisterSecret: "secret-" + id,
		}); err != nil {
			t.Fatalf("SaveClient %s: %v", id, err)
		}
	}
	mk("r8-active", true, now.Add(30*24*time.Hour), 50, 0)
	mk("r8-expired", true, now.Add(-time.Hour), 50, 0)
	mk("r8-quota", true, now.Add(30*24*time.Hour), 1, 2<<30)
	mk("r8-disabled", false, now.Add(30*24*time.Hour), 50, 0)
	mk("r8-lifetime", true, time.Time{}, 0, 0)
	h.ws.clients.Reload()
	h.seed(func(st *salesBotState) {
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "fa"}
		for _, id := range []string{"r8-active", "r8-expired", "r8-quota", "r8-disabled", "r8-lifetime"} {
			// Stale stored expiry on purpose (lifetime included).
			st.Subscriptions[id] = &salesBotSubscription{
				TelegramUserID: 222, PanelClientID: id, Profile: "gaming",
				ExpiresAt: now.Add(90 * 24 * time.Hour).Unix(), CreatedAt: now.Unix(),
			}
		}
	})
	res := h.miniAPI(t, map[string]any{"init_data": h.initData(222, "buyer"), "action": "me"})
	state, _ := res["state"].(map[string]any)
	subs, _ := state["subs"].([]any)
	got := map[string]map[string]any{}
	for _, s := range subs {
		m, _ := s.(map[string]any)
		got[m["client_id"].(string)] = m
	}
	want := map[string]string{
		"r8-active": "active", "r8-expired": "expired",
		"r8-quota": "quota_exceeded", "r8-disabled": "disabled",
		"r8-lifetime": "active",
	}
	for id, status := range want {
		if got[id] == nil || got[id]["status"] != status {
			t.Errorf("sub %s status = %v, want %s (entry %v)", id, got[id]["status"], status, got[id])
		}
	}
	if got["r8-lifetime"]["lifetime"] != true || got["r8-lifetime"]["expires_at"] != float64(0) {
		t.Errorf("lifetime entry = %v, want lifetime=true expires_at=0", got["r8-lifetime"])
	}
	if got["r8-quota"]["quota_exceeded"] != true {
		t.Errorf("quota entry = %v, want quota_exceeded=true", got["r8-quota"])
	}
}

// Round 8 (mini app servers): degraded / empty-status / stale
// gateways and gateways whose logical nodes are disabled read
// "online". Only an enabled logical node in scope on a serving
// (or internal-running) gateway counts. Round 10: the buyer API
// exposes only any_online, never the counts.
func TestRound8MiniAppServersServingEnabledNodeScope(t *testing.T) {
	h := newShopHarness(t)
	rt := &salesBotRuntime{ws: h.ws}
	base := rt.miniAppServers()
	if len(base) != 1 {
		t.Fatalf("servers = %v, want only any_online", base)
	}
	baseAny, _ := base["any_online"].(bool)
	now := time.Now().Unix()
	gw := func(id, owner, status string, heartbeat int64) {
		t.Helper()
		if err := h.ws.db.SaveGateway(database.Gateway{
			ID: id, Name: id, OwnerResellerID: owner, Enabled: true,
			ApprovalStatus:  database.GatewayApproved,
			LastHeartbeatAt: heartbeat, LastReportedStatus: status,
		}); err != nil {
			t.Fatalf("SaveGateway %s: %v", id, err)
		}
	}
	node := func(id, gwID string, enabled bool) {
		t.Helper()
		if err := h.ws.db.SaveLogicalNode(database.LogicalNode{
			ID: id, GatewayID: gwID, TenantID: "tenant-" + id, Name: id,
			Enabled: enabled, Plan: "gaming",
		}); err != nil {
			t.Fatalf("SaveLogicalNode %s: %v", id, err)
		}
	}
	gw("r8-gw-degraded", "", "degraded", now)
	node("r8-n-degraded", "r8-gw-degraded", true)
	gw("r8-gw-empty", "", "", now)
	node("r8-n-empty", "r8-gw-empty", true)
	gw("r8-gw-stale", "", "serving", now-3600)
	node("r8-n-stale", "r8-gw-stale", true)
	gw("r8-gw-alloff", "", "serving", now)
	node("r8-n-alloff", "r8-gw-alloff", false)
	// A reseller's serving node never serves master buyers.
	gw("r8-gw-reseller", "r8-reseller", "serving", now)
	node("r8-n-reseller", "r8-gw-reseller", true)

	// Degraded/empty/stale/all-disabled/reseller-owned add no
	// online server for master buyers.
	got := rt.miniAppServers()
	if got["any_online"] != baseAny {
		t.Errorf("master servers = %v, want any_online unchanged from base %v", got, base)
	}
	gw("r8-gw-serving", "", "serving", now)
	node("r8-n-serving", "r8-gw-serving", true)
	node("r8-n-serving-off", "r8-gw-serving", false)
	if got = rt.miniAppServers(); got["any_online"] != true {
		t.Errorf("master servers = %v, want any_online true with a serving node", got)
	}

	// Reseller scope: only its allowed enabled nodes; a disabled
	// allowed node (the old internal-node hole) counts for nothing.
	if err := h.ws.db.SaveReseller(database.Reseller{
		ID: "r8-reseller", Username: "r8", Enabled: true,
		NodeMode:       database.NodeModeMaster,
		AllowedNodeIDs: []string{"r8-n-serving", "r8-n-alloff", "r8-n-degraded"},
	}); err != nil {
		t.Fatal(err)
	}
	h.ws.salesScope = "r8-reseller"
	got = rt.miniAppServers()
	if got["any_online"] != true {
		t.Errorf("reseller servers = %v, want any_online true (serving allowed)", got)
	}
	// Without the serving node allowed, degraded + disabled
	// allowed nodes read offline.
	reseller, err := h.ws.db.GetReseller("r8-reseller")
	if err != nil || reseller == nil {
		t.Fatalf("GetReseller: %v %v", reseller, err)
	}
	reseller.AllowedNodeIDs = []string{"r8-n-alloff", "r8-n-degraded"}
	if err := h.ws.db.SaveReseller(*reseller); err != nil {
		t.Fatal(err)
	}
	if got = rt.miniAppServers(); got["any_online"] != false {
		t.Errorf("reseller servers = %v, want any_online false without a serving allowed node", got)
	}
	h.ws.salesScope = ""
}

// Round 8 (portal): a reseller-owned client with no brand name got
// the Persian neutral title even on the English portal; and the
// per-client delivery links for the master-panel copy card must
// carry the owner's domain, never the master's.
func TestRound8PortalNeutralTitleLangAndOwnerLinks(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.master.ir"
	ws.settings.WebPort = 443
	// 1.0.69: DoH is advertised only with a valid cert + ready
	// listener covering the owner's domain.
	seedReadyTransport(t, ws, "sub.reseller.ir")
	if err := ws.db.SaveReseller(database.Reseller{
		ID: "r8-owner", Username: "r8owner", Enabled: true,
		SubDomain: "sub.reseller.ir",
	}); err != nil {
		t.Fatal(err)
	}
	client := database.Client{
		ID: "r8-owned", UUID: database.GenerateUUID(), Name: "owned",
		Token: "tok-r8-owned", Enabled: true, CreatedAt: time.Now(),
		ExpiresAt:       time.Now().Add(30 * 24 * time.Hour),
		RegisterSecret:  "secret-r8-owned",
		OwnerResellerID: "r8-owner",
	}
	if err := ws.db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	ws.clients.Reload()

	req := httptest.NewRequest(http.MethodGet, "/sub/"+client.Token+"?lang=en", nil)
	req.RemoteAddr = "198.51.100.61:12345"
	w := httptest.NewRecorder()
	ws.buildAdminHandler().ServeHTTP(w, req)
	body := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("portal = %d", w.Code)
	}
	if !strings.Contains(body, "Subscription") {
		t.Error("English reseller portal missing neutral Subscription title")
	}
	if strings.Contains(body, "اشتراک") {
		t.Error("English reseller portal still shows the Persian neutral title")
	}

	req = httptest.NewRequest(http.MethodGet, "/sub/"+client.Token+"?lang=fa", nil)
	req.RemoteAddr = "198.51.100.61:12345"
	w = httptest.NewRecorder()
	ws.buildAdminHandler().ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), "اشتراک") {
		t.Error("Persian reseller portal missing neutral اشتراک title")
	}

	req = httptest.NewRequest(http.MethodGet, "/api/sub/"+client.Token, nil)
	req.RemoteAddr = "198.51.100.61:12345"
	w = httptest.NewRecorder()
	ws.buildAdminHandler().ServeHTTP(w, req)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("sub data not JSON: %v (%q)", err, w.Body.String())
	}
	for _, key := range []string{"subscription_link", "register_link", "doh_url"} {
		link, _ := out[key].(string)
		if !strings.Contains(link, "sub.reseller.ir") {
			t.Errorf("%s = %q, want owner domain sub.reseller.ir", key, link)
		}
		if strings.Contains(link, "master.ir") {
			t.Errorf("%s = %q leaks the master domain", key, link)
		}
	}
}
