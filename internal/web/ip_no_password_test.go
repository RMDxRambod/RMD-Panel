package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Master opt-in "register IP without password": with it on, no
// secret field, label, hint or request may reach the buyer and
// registration works token-only; with it off the secret stays
// required exactly as before.
func TestIPRegisterNoPasswordPortalAndAPI(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	handler := ws.buildAdminHandler()

	client, err := ws.clients.CreateClient("NoPass", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	if client.RegisterSecret == "" {
		t.Fatal("created client has no register secret to hide")
	}
	get := func(path string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "198.51.100.90:12345"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	post := func(token, body, remote string) (int, string) {
		var rdr *strings.Reader
		if body == "" {
			rdr = strings.NewReader("")
		} else {
			rdr = strings.NewReader(body)
		}
		req := httptest.NewRequest(http.MethodPost, "/ip/"+token, rdr)
		req.RemoteAddr = remote
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}

	// --- password mode (default): field shown, secret required.
	if code, body := get("/sub/" + client.Token); code != 200 ||
		!strings.Contains(body, `id="register-secret"`) ||
		!strings.Contains(body, "رمز ثبت") {
		t.Fatalf("password-mode page lost the secret field: %d", code)
	}
	if code, body := post(client.Token, `{}`, "198.51.100.91:1"); code != 400 ||
		!strings.Contains(body, "secret_empty") {
		t.Fatalf("password-mode empty secret: %d %s", code, body)
	}
	if code, _ := post(client.Token, `{"secret":"wrong"}`, "198.51.100.92:1"); code == 200 {
		t.Fatal("password-mode wrong secret registered")
	}

	// --- no-password mode on.
	if err := ws.db.SetSetting("ip_register_no_password", true); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "?lang=en"} {
		code, body := get("/sub/" + client.Token + suffix)
		if code != 200 {
			t.Fatalf("no-password page %q: %d", suffix, code)
		}
		for _, banned := range []string{
			`id="register-secret"`, "رمز ثبت", "Registration Secret",
			"register_secret", "secret-empty", "secret_not_issued",
			client.RegisterSecret,
		} {
			if strings.Contains(body, banned) {
				t.Fatalf("no-password page %q still contains %q", suffix, banned)
			}
		}
		if !strings.Contains(body, `id="manual-ip"`) {
			t.Fatalf("no-password page %q lost the manual IP field", suffix)
		}
	}
	// GET explainer carries no secret text either.
	if _, body := get("/ip/" + client.Token); strings.Contains(body, "رمز") ||
		strings.Contains(strings.ToLower(body), "secret") {
		t.Fatalf("no-password explainer mentions secret: %s", body)
	}
	// Own IP with an empty JSON body, then a manual IP with a
	// wrong secret field (ignored), then an empty body entirely.
	if code, body := post(client.Token, `{}`, "198.51.100.93:1"); code != 200 {
		t.Fatalf("no-password own-IP register: %d %s", code, body)
	}
	if code, body := post(client.Token, `{"secret":"wrong","ip":"203.0.113.55"}`, "198.51.100.94:1"); code != 200 {
		t.Fatalf("no-password manual-IP register: %d %s", code, body)
	}
	legacy, err := ws.clients.CreateClient("LegacyNoSecret", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws.db.MutateClient(legacy.ID, func(c *database.Client) error {
		c.RegisterSecret = ""
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if code, body := post(legacy.Token, "", "198.51.100.95:1"); code != 200 {
		t.Fatalf("no-password legacy no-secret register: %d %s", code, body)
	}
	fresh, err := ws.db.GetClient(client.ID)
	if err != nil || fresh == nil {
		t.Fatalf("reload client: %v", err)
	}
	// Default device cap is 1, so the manual bind replaced the
	// own-IP bind; both calls above already proved 200.
	joined := strings.Join(fresh.AllowedIPs, ",")
	if !strings.Contains(joined, "203.0.113.55") {
		t.Fatalf("registered IPs = %v", fresh.AllowedIPs)
	}
	// /api/sub flag on, and no secret even for the owner copy-card
	// path is covered by the public caller here.
	code, body := get("/api/sub/" + client.Token)
	if code != 200 {
		t.Fatalf("/api/sub: %d %s", code, body)
	}
	var sub map[string]any
	if err := json.Unmarshal([]byte(body), &sub); err != nil {
		t.Fatal(err)
	}
	if sub["ip_register_no_password"] != true {
		t.Fatalf("/api/sub flag = %v", sub["ip_register_no_password"])
	}
	if strings.Contains(body, client.RegisterSecret) {
		t.Fatal("/api/sub leaked the register secret in no-password mode")
	}
}

// The setting rides the gateway snapshot per tenant (and
// top-level), and saving it bumps gateway config versions so a
// heartbeat hash cache cannot answer "unchanged" and starve the
// node of the new value.
func TestIPRegisterNoPasswordSnapshotAndSettingsBump(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	gw := database.Gateway{
		ID: "gw-nopass", Name: "gw-nopass", Enabled: true, ConfigVersion: 7,
		ApprovalStatus: database.GatewayApproved, CreatedAt: now, UpdatedAt: now,
	}
	if err := ws.db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveLogicalNode(database.LogicalNode{
		ID: "node-nopass", GatewayID: gw.ID, TenantID: "tenant-nopass",
		Name: "node-nopass", Enabled: true, Plan: "gaming",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SetSetting("ip_register_no_password", true); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := ws.gatewayConfigErrBoundary(&gw, now)
	if err != nil {
		t.Fatal(err)
	}
	if cfg["ip_register_no_password"] != true {
		t.Fatalf("snapshot top-level flag = %v", cfg["ip_register_no_password"])
	}
	tenants, _ := cfg["tenants"].([]map[string]any)
	if len(tenants) != 1 || tenants[0]["ip_register_no_password"] != true {
		t.Fatalf("snapshot tenants flag = %v", cfg["tenants"])
	}

	// Saving the setting through the panel bumps the gateway.
	req := httptest.NewRequest(http.MethodPost, "/api/settings",
		strings.NewReader(`{"ip_register_no_password":false}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ws.handleSettings(w, req)
	if w.Code != 200 {
		t.Fatalf("handleSettings: %d %s", w.Code, w.Body.String())
	}
	fresh, err := ws.db.GetGateway(gw.ID)
	if err != nil || fresh == nil {
		t.Fatalf("reload gateway: %v", err)
	}
	if fresh.ConfigVersion <= gw.ConfigVersion {
		t.Fatalf("gateway config version not bumped: %d -> %d", gw.ConfigVersion, fresh.ConfigVersion)
	}
	if ws.ipRegisterNoPassword() {
		t.Fatal("setting did not turn back off")
	}
}

// Mini-app + bot delivery: no secret in state, card, guide or
// FAQ and token-only registration while the opt-in is on; the
// secret is required again when it is off.
func TestIPRegisterNoPasswordMiniAppAndBot(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	client, err := ws.clients.CreateClient("MiniBuyer", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	rt := &salesBotRuntime{ws: ws, ctx: context.Background(),
		state: &salesBotState{}, now: 1700000000}
	rt.state.Shop.ensure()
	rt.state.Users = map[string]*salesBotUser{"42": {ID: 42}}
	rt.state.Subscriptions = map[string]*salesBotSubscription{
		client.ID: {TelegramUserID: 42, PanelClientID: client.ID, Profile: "gaming"},
	}
	u := rt.state.Users["42"]

	// Password mode: secret delivered and required.
	if text, _ := rt.deliveryText("fa", "sub_ready", "gaming", 0, 30, 50, nil, client); !strings.Contains(text, client.RegisterSecret) {
		t.Fatal("password-mode delivery lost the secret")
	}
	if code, _, _ := rt.registerSubIP(u, client.ID, "", "198.51.100.30"); code != "secret_required" {
		t.Fatalf("password-mode miniapp register code = %q", code)
	}
	if code, _, _ := rt.registerSubIP(u, client.ID, "wrong", "198.51.100.30"); code == "" {
		t.Fatal("password-mode miniapp wrong secret registered")
	}

	if err := ws.db.SetSetting("ip_register_no_password", true); err != nil {
		t.Fatal(err)
	}
	text, _ := rt.deliveryText("fa", "sub_ready", "gaming", 0, 30, 50, nil, client)
	card := rt.subscriptionCard("fa", nil, client)
	for name, s := range map[string]string{
		"delivery": text, "card": card,
		"guide": rt.sbTrNoPassword("fa", "guide_steps"),
		"faq":   rt.sbTrNoPassword("fa", "faq_body"),
		"hint":  rt.sbTrNoPassword("en", "open_link_hint"),
	} {
		if strings.Contains(s, client.RegisterSecret) || strings.Contains(s, "رمز ثبت") ||
			strings.Contains(strings.ToLower(s), "registration secret") {
			t.Fatalf("no-password %s still mentions the secret:\n%s", name, s)
		}
	}
	state := rt.miniAppState(u)
	if state["ip_register_no_password"] != true {
		t.Fatalf("miniapp flag = %v", state["ip_register_no_password"])
	}
	subs, _ := state["subs"].([]map[string]any)
	if len(subs) != 1 {
		t.Fatalf("miniapp subs = %v", state["subs"])
	}
	if _, ok := subs[0]["register_secret"]; ok {
		t.Fatal("miniapp state still carries register_secret")
	}
	if code, _, _ := rt.registerSubIP(u, client.ID, "", "198.51.100.31"); code != "" {
		t.Fatalf("no-password miniapp register code = %q", code)
	}
	// A different IP replaces the old one automatically (cap 1);
	// no delete/reset step exists for the buyer.
	code, replaced, _ := rt.registerSubIP(u, client.ID, "wrong", "198.51.100.32")
	if code != "" {
		t.Fatalf("no-password miniapp re-register code = %q", code)
	}
	if len(replaced) != 1 || replaced[0] != "198.51.100.31" {
		t.Fatalf("replaced = %v, want [198.51.100.31]", replaced)
	}
	// Page source: register button not gated on a secret and
	// the secret block hidden behind the flag.
	page := miniAppHTML
	for _, want := range []string{
		"!S.ip_register_no_password && sb.register_secret",
		"if (!S.ip_register_no_password && el.dataset.secret) payload.secret",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("miniapp page missing %q", want)
		}
	}
}
