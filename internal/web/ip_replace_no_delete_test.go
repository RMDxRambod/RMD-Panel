package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

// Buyer IP rule: no delete/reset-IP section anywhere buyer-facing
// (portal, mini app, bot guide); registering a different IP
// replaces the oldest at the device cap instead of dead-ending,
// and success/failure answers say so plainly in fa/en. Operator
// removal (panel remove_ip) is untouched.
func TestBuyerIPNoDeleteAutoReplace(t *testing.T) {
	// No buyer delete/reset affordance in the portal page (all
	// themes render this one template) or the mini-app page.
	for name, page := range map[string]string{
		"portal":  portalPageHTML,
		"miniapp": miniAppHTML,
	} {
		for _, banned := range []string{
			"data-reset-ip", "sub/reset-ip", "resetIP",
			"بازنشانی آی‌پی", "حذف آی‌پی ثبت‌شده", "Reset IP",
		} {
			if strings.Contains(page, banned) {
				t.Errorf("%s page still carries buyer IP-delete marker %q", name, banned)
			}
		}
	}
	// Portal success strings distinguish registered/replaced/already.
	for _, bundle := range []portalText{portalFa, portalEn} {
		if bundle.MsgRegisterOK == "" || bundle.MsgRegisterReplaced == "" || bundle.MsgRegisterAlready == "" {
			t.Fatalf("portal bundle missing register notice: %+v", bundle.MsgRegisterReplaced)
		}
		if !strings.Contains(bundle.HintSecret, "delete") && !strings.Contains(bundle.HintSecret, "حذف") {
			t.Fatalf("portal hint does not say no manual delete: %q", bundle.HintSecret)
		}
	}
	// Bot guide says the same.
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	rt := &salesBotRuntime{ws: ws, ctx: context.Background(),
		state: &salesBotState{}, now: 1700000000}
	rt.state.Shop.ensure()
	for _, lang := range []string{"fa", "en"} {
		guide := rt.sbTrNoPassword(lang, "guide_steps")
		if !strings.Contains(guide, "جای آی‌پی قدیمی") && !strings.Contains(guide, "replaces the old IP") {
			t.Fatalf("bot guide (%s) lacks auto-replace line:\n%s", lang, guide)
		}
	}

	client, err := ws.clients.CreateClient("ReplaceBuyer", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	// Device cap 2: two addresses accumulate, the third replaces
	// the oldest — never a refusal, never above the cap.
	if _, err := ws.db.MutateClient(client.ID, func(c *database.Client) error {
		c.MaxClients = 2
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ws.clients.Reload()
	rt.state.Users = map[string]*salesBotUser{"7": {ID: 7}}
	rt.state.Subscriptions = map[string]*salesBotSubscription{
		client.ID: {TelegramUserID: 7, PanelClientID: client.ID, Profile: "gaming"},
	}
	u := rt.state.Users["7"]

	if code, replaced, _ := rt.registerSubIP(u, client.ID, client.RegisterSecret, "198.51.100.1"); code != "" || len(replaced) != 0 {
		t.Fatalf("first register code=%q replaced=%v", code, replaced)
	}
	if code, replaced, _ := rt.registerSubIP(u, client.ID, client.RegisterSecret, "198.51.100.2"); code != "" || len(replaced) != 0 {
		t.Fatalf("second register under cap code=%q replaced=%v", code, replaced)
	}
	code, replaced, already := rt.registerSubIP(u, client.ID, client.RegisterSecret, "198.51.100.3")
	if code != "" || already || len(replaced) != 1 || replaced[0] != "198.51.100.1" {
		t.Fatalf("third register at cap code=%q replaced=%v already=%v", code, replaced, already)
	}
	stored, err := ws.db.GetClient(client.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(stored.AllowedIPs, ","); got != "198.51.100.2,198.51.100.3" {
		t.Fatalf("allowed IPs = %s, want cap kept with oldest replaced", got)
	}
	// Same address again: already, nothing displaced.
	if code, replaced, already := rt.registerSubIP(u, client.ID, client.RegisterSecret, "198.51.100.3"); code != "" || !already || len(replaced) != 0 {
		t.Fatalf("repeat register code=%q replaced=%v already=%v", code, replaced, already)
	}
	// Failure is clear and leaves the registered IPs untouched.
	if code, _, _ := rt.registerSubIP(u, client.ID, "wrong", "198.51.100.9"); code != "secret_invalid" {
		t.Fatalf("wrong-secret code = %q", code)
	}
	if msg := ipRegisterErrText("fa", "secret_invalid"); !strings.Contains(msg, "انجام نشد") {
		t.Fatalf("fa failure notice unclear: %q", msg)
	}
	stored, _ = ws.db.GetClient(client.ID)
	if got := strings.Join(stored.AllowedIPs, ","); got != "198.51.100.2,198.51.100.3" {
		t.Fatalf("failed register changed IPs: %s", got)
	}
	if notice := ipRegisterNotice("en", []string{"198.51.100.1"}, false); !strings.Contains(notice, "replaced the old one") {
		t.Fatalf("en replaced notice unclear: %q", notice)
	}

	// Portal API: cap-1 client, a different manual IP replaces the
	// old one and the JSON says ip_replaced with fa/en messages.
	portalClient, err := ws.clients.CreateClient("PortalReplace", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	handler := ws.buildAdminHandler()
	post := func(body string) map[string]any {
		req := httptest.NewRequest(http.MethodPost, "/ip/"+portalClient.Token, strings.NewReader(body))
		req.RemoteAddr = "203.0.113.40:12345"
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("portal register %d: %s", w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := post(`{"secret":"` + portalClient.RegisterSecret + `","ip":"203.0.113.41"}`)
	if first["ip_replaced"] != false {
		t.Fatalf("first portal register ip_replaced = %v", first["ip_replaced"])
	}
	second := post(`{"secret":"` + portalClient.RegisterSecret + `","ip":"203.0.113.42"}`)
	if second["ip_replaced"] != true {
		t.Fatalf("second portal register must report replacement: %v", second)
	}
	if msg, _ := second["message_fa"].(string); !strings.Contains(msg, "جای آی‌پی قدیمی") {
		t.Fatalf("portal message_fa unclear: %q", msg)
	}
	if msg, _ := second["message_en"].(string); !strings.Contains(msg, "replaced the old one") {
		t.Fatalf("portal message_en unclear: %q", msg)
	}
	stored, _ = ws.db.GetClient(portalClient.ID)
	if got := strings.Join(stored.AllowedIPs, ","); got != "203.0.113.42" {
		t.Fatalf("portal allowed IPs = %s, want only the new IP", got)
	}
}
