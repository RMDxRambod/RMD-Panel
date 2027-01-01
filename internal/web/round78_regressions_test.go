package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// Round 78 (area B): allowed_plans nil vs [], loopback webhook
// redaction, save_shop caps, ticket/wallet delivered, bulk_price
// floor. Broadcast cancel UI + Python lanes have their own tests.

// 1: nil allowed_plans is legacy/unrestricted, explicit [] is
// NO plan — on create, on edit, in inheritance, in catalogue
// validation, in the bot's sellable set and in trial terms.
func TestR78AllowedPlansNilVsEmpty(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()

	// Create with explicit []: persists as [] (not gaming, not nil).
	none, err := ws.createReseller(resellerInput{
		Username: "r78none", Password: testAdminPassword,
		BillingMode: database.BillingPayg, AllowedPlans: []string{},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := ws.db.GetReseller(none.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.AllowedPlans == nil || len(reloaded.AllowedPlans) != 0 {
		t.Fatalf("explicit [] allowed_plans reloaded as %#v, want empty non-nil", reloaded.AllowedPlans)
	}
	if got := ws.resellerAllowedPlans(reloaded); len(got) != 0 {
		t.Fatalf("resellerAllowedPlans([]) = %v, want none", got)
	}
	master := []service.SalesPlan{{ID: "g30", Name: "G", ProfilePlan: "gaming", Days: 30, Price: 100, Enabled: true}}
	if got := inheritedResellerPlans(reloaded, master); len(got) != 0 {
		t.Fatalf("inheritedResellerPlans([]) = %+v, want none", got)
	}
	if _, err := service.ValidateSalesPlans(master, reloaded.AllowedPlans); err == nil {
		t.Fatal("ValidateSalesPlans with [] allowed accepted a plan")
	}

	// Create without allowed_plans: gaming default.
	def, err := ws.createReseller(resellerInput{
		Username: "r78def", Password: testAdminPassword,
		BillingMode: database.BillingPayg,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(def.AllowedPlans) != 1 || def.AllowedPlans[0] != "gaming" {
		t.Fatalf("create default allowed_plans = %v, want [gaming]", def.AllowedPlans)
	}

	// Legacy record (nil in storage): unrestricted everywhere.
	legacy := database.Reseller{ID: sbRandomHex(8), Username: "r78legacy",
		Enabled: true, CreatedAt: now, UpdatedAt: now}
	if err := ws.db.SaveReseller(legacy); err != nil {
		t.Fatal(err)
	}
	legacyReloaded, err := ws.db.GetReseller(legacy.ID)
	if err != nil {
		t.Fatal(err)
	}
	if legacyReloaded.AllowedPlans != nil {
		t.Fatalf("legacy allowed_plans reloaded as %#v, want nil", legacyReloaded.AllowedPlans)
	}
	if got := ws.resellerAllowedPlans(legacyReloaded); len(got) != 1 || got[0] != "gaming" {
		t.Fatalf("resellerAllowedPlans(nil) = %v, want [gaming]", got)
	}
	if got := inheritedResellerPlans(legacyReloaded, master); len(got) != 1 {
		t.Fatalf("inheritedResellerPlans(nil) = %+v, want master plans", got)
	}
	if _, err := service.ValidateSalesPlans(master, nil); err != nil {
		t.Fatalf("ValidateSalesPlans nil allowed: %v", err)
	}
	// buildResellerView still fills only nil (unchanged).
	if v := buildResellerView(legacyReloaded, nil, true, 0, paygSettings{}); len(v.AllowedPlans) != 1 {
		t.Fatalf("view of legacy = %v, want [gaming]", v.AllowedPlans)
	}
	if v := buildResellerView(reloaded, nil, true, 0, paygSettings{}); v.AllowedPlans == nil || len(v.AllowedPlans) != 0 {
		t.Fatalf("view of [] = %#v, want empty non-nil", v.AllowedPlans)
	}

	// Edit [] cuts selling: bot sellable set + trial empty.
	if err := ws.updateReseller(def, resellerInput{AllowedPlans: []string{}},
		now, map[string]bool{"allowed_plans": true}); err != nil {
		t.Fatal(err)
	}
	cut, err := ws.db.GetReseller(def.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cut.AllowedPlans == nil || len(cut.AllowedPlans) != 0 {
		t.Fatalf("after edit [] allowed_plans = %#v", cut.AllowedPlans)
	}
	ws.salesScope = def.ID
	rt := ws.newSalesBotRuntime(context.Background(), ws.loadSalesBot())
	rt.cfg.Plans = master
	rt.cfg.TrialEnabled = true
	if got := rt.enabledPlans(); len(got) != 0 {
		t.Fatalf("enabledPlans after [] edit = %+v, want none (selling cut)", got)
	}
	if profile, _, _ := rt.trialTerms(); profile != "" {
		t.Fatalf("trialTerms profile after [] edit = %q, want empty", profile)
	}
	ws.salesScope = legacy.ID
	rt = ws.newSalesBotRuntime(context.Background(), ws.loadSalesBot())
	rt.cfg.Plans = master
	if got := rt.enabledPlans(); len(got) != 1 {
		t.Fatalf("enabledPlans legacy = %+v, want master plan", got)
	}
	ws.salesScope = ""
}

// 4: a scoped key sees a loopback webhook with a redacted URL and
// cannot read its deliveries; the admin still sees everything.
func TestR78LoopbackWebhookRedactedForScopedKey(t *testing.T) {
	ws, h, _, cleanup := panelMulti(t)
	defer cleanup()
	w := pubReq(t, h, "POST", "/api/v1/api-keys",
		`{"name":"wh78","scopes":["webhooks:write"]}`, pubMasterKey, nil)
	whKey, _ := pubData(t, w)["api_key"].(string)
	if whKey == "" {
		t.Fatalf("scoped key missing: %s", w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v2/webhooks",
		`{"name":"local","url":"http://127.0.0.1:9999/secret-hook","events":["ping"],"enabled":true}`,
		pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("admin loopback create = %d %s", w.Code, w.Body.String())
	}
	loopID, _ := pubData(t, w)["webhook"].(map[string]any)["id"].(string)
	// Seed a delivery for it.
	if err := ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		st.Deliveries = append(st.Deliveries, database.PublicWebhookDelivery{
			ID: "d78", WebhookID: loopID, Event: "ping", Attempts: 1,
			Error: "dial http://127.0.0.1:9999/secret-hook refused",
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Scoped list + single read: URL redacted, no internal leak.
	for _, path := range []string{"/api/v2/webhooks", "/api/v2/webhooks/" + loopID} {
		w = pubReq(t, h, "GET", path, "", whKey, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("scoped GET %s = %d %s", path, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "127.0.0.1") ||
			strings.Contains(w.Body.String(), "secret-hook") {
			t.Fatalf("scoped GET %s leaked loopback URL: %s", path, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"url":"***"`) {
			t.Fatalf("scoped GET %s url not redacted: %s", path, w.Body.String())
		}
	}
	// Scoped deliveries: per-webhook 403, global list filtered.
	w = pubReq(t, h, "GET", "/api/v2/webhooks/"+loopID+"/deliveries", "", whKey, nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("scoped loopback deliveries = %d %s, want 403", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v2/webhooks/deliveries", "", whKey, nil)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "secret-hook") ||
		strings.Contains(w.Body.String(), loopID) {
		t.Fatalf("scoped global deliveries leaked: %d %s", w.Code, w.Body.String())
	}
	// Admin still sees the URL and the deliveries.
	w = pubReq(t, h, "GET", "/api/v2/webhooks/"+loopID, "", pubMasterKey, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "127.0.0.1:9999/secret-hook") {
		t.Fatalf("admin loopback read = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v2/webhooks/"+loopID+"/deliveries", "", pubMasterKey, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "d78") {
		t.Fatalf("admin loopback deliveries = %d %s", w.Code, w.Body.String())
	}
}

// 6: save_shop collection caps at host parity.
func TestR78SaveShopCaps(t *testing.T) {
	join := func(n int) []salesJoinChannel {
		out := make([]salesJoinChannel, n)
		for i := range out {
			out[i] = salesJoinChannel{Chat: fmt.Sprintf("@chan%d", i)}
		}
		return out
	}
	cases := []struct {
		name string
		cfg  salesShopConfig
		ok   bool
	}{
		{"join 10", salesShopConfig{JoinChannels: join(10)}, true},
		{"join 11", salesShopConfig{JoinChannels: join(11)}, false},
		{"deps 11", salesShopConfig{TicketDepartments: []string{
			"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11"}}, false},
		{"dep long", salesShopConfig{TicketDepartments: []string{strings.Repeat("x", 41)}}, false},
		{"education 31", salesShopConfig{Education: make([]salesGuideItem, 31)}, false},
		{"education body long", salesShopConfig{Education: []salesGuideItem{
			{Title: "t", Body: strings.Repeat("x", 3001)}}}, false},
		{"buttons 21", salesShopConfig{CustomButtons: make([]salesCustomButton, 21)}, false},
		{"button label long", salesShopConfig{CustomButtons: []salesCustomButton{
			{Label: strings.Repeat("x", 81)}}}, false},
		{"text long", salesShopConfig{Texts: map[string]string{
			"faq": strings.Repeat("x", 8001)}}, false},
		{"ok", salesShopConfig{
			JoinChannels: join(2), TicketDepartments: []string{"فروش"},
			Education:     []salesGuideItem{{Title: "t", Body: "b"}},
			CustomButtons: []salesCustomButton{{Label: "l"}},
			Texts:         map[string]string{"faq": "f"},
		}, true},
	}
	for _, tc := range cases {
		cfg := tc.cfg
		cfg.ensure()
		err := validateShopConfigForSave(&cfg)
		if tc.ok && err != nil {
			t.Errorf("%s: %v, want ok", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s: accepted, want cap error", tc.name)
		}
	}
	// Live-test cap: 11 brand-new channels refuse before any
	// Telegram call (no token configured on this runtime).
	h := newShopHarness(t)
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	in := salesShopConfig{JoinChannels: join(11)}
	if err := validateJoinChannelsForSave(rt, nil, &in); err == nil ||
		!strings.Contains(err.Error(), "حداکثر") {
		t.Fatalf("11 new join channels = %v, want per-save test cap", err)
	}
}

// 7+8: ticket_reply/close and wallet_adjust report delivered
// honestly; bulk_price floors enabled plans at 1 and counts
// only real changes.
func TestR78DeliveredAndBulkPrice(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Tickets["7"] = &salesTicket{ID: 7, TelegramUserID: 222, Status: "open"}
		st.Tickets["8"] = &salesTicket{ID: 8, TelegramUserID: 222, Status: "answered"}
		if st.Users == nil {
			st.Users = map[string]*salesBotUser{}
		}
		st.Users["222"] = &salesBotUser{ID: 222, WalletBalance: 1000}
	})

	// Telegram refuses: delivered=false, state still saved.
	h.fake.mu.Lock()
	h.fake.fail = map[string]bool{"sendMessage": true}
	h.fake.mu.Unlock()
	res, err := panelDo(t, h.ws, "ticket_reply", map[string]any{"id": 7, "text": "hi"})
	if err != nil {
		t.Fatal(err)
	}
	if m := res.(map[string]any); m["answered"] != true || m["delivered"] != false {
		t.Fatalf("ticket_reply refused = %+v, want answered+delivered=false", m)
	}
	if st := h.ws.loadSalesBotState(); st.Tickets["7"].Status != "answered" {
		t.Fatalf("ticket 7 status = %q, want answered", st.Tickets["7"].Status)
	}
	res, err = panelDo(t, h.ws, "ticket_close", map[string]any{"id": 8})
	if err != nil {
		t.Fatal(err)
	}
	if m := res.(map[string]any); m["closed"] != true || m["delivered"] != false {
		t.Fatalf("ticket_close refused = %+v, want closed+delivered=false", m)
	}
	res, err = panelDo(t, h.ws, "wallet_adjust", map[string]any{"user_id": 222, "delta": 500})
	if err != nil {
		t.Fatal(err)
	}
	if m := res.(map[string]any); m["delivered"] != false {
		t.Fatalf("wallet_adjust refused = %+v, want delivered=false", m)
	}

	// Telegram accepts: delivered=true.
	h.fake.mu.Lock()
	h.fake.fail = nil
	h.fake.mu.Unlock()
	res, err = panelDo(t, h.ws, "ticket_reply", map[string]any{"id": 7, "text": "again"})
	if err != nil {
		t.Fatal(err)
	}
	if m := res.(map[string]any); m["delivered"] != true {
		t.Fatalf("ticket_reply ok = %+v, want delivered=true", m)
	}

	// bulk_price: enabled plan at 5 with -90% floors to 1, not 0;
	// repeating it changes nothing (changed=0).
	bot := h.ws.loadSalesBot()
	bot.Plans = []service.SalesPlan{
		{ID: "cheap", Name: "Cheap", ProfilePlan: "gaming", Days: 30, Price: 5, Enabled: true},
		{ID: "off", Name: "Off", ProfilePlan: "gaming", Days: 30, Price: 5, Enabled: false},
	}
	if err := h.ws.saveSalesBot(bot); err != nil {
		t.Fatal(err)
	}
	res, err = panelDo(t, h.ws, "bulk_price", map[string]any{"percent": -90, "enabled_only": false})
	if err != nil {
		t.Fatal(err)
	}
	if m := res.(map[string]any); m["changed"] != 2 {
		t.Fatalf("bulk_price changed = %+v, want 2", m)
	}
	plans := h.ws.loadSalesBot().Plans
	if plans[0].Price != 1 {
		t.Fatalf("enabled plan price = %d, want floor 1", plans[0].Price)
	}
	if plans[1].Price != 0 {
		t.Fatalf("disabled plan price = %d, want 0", plans[1].Price)
	}
	res, err = panelDo(t, h.ws, "bulk_price", map[string]any{"percent": -90, "enabled_only": false})
	if err != nil {
		t.Fatal(err)
	}
	if m := res.(map[string]any); m["changed"] != 0 {
		t.Fatalf("bulk_price repeat changed = %+v, want 0", m)
	}
	if got := h.ws.loadSalesBot().Plans[0].Price; got != 1 {
		t.Fatalf("enabled plan price after repeat = %d, want 1", got)
	}
}
