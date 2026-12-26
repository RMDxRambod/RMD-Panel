package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// Panel offer caps: duration + user cap on the panel sale, enforced
// for PAYG, shown to the buyer, renewed together.

func pocRuntime(ws *WebServer, now int64) *salesBotRuntime {
	return &salesBotRuntime{ws: ws, ctx: context.Background(), now: now,
		state: ws.loadSalesBotStateForScope("")}
}

func pocSetOffer(t *testing.T, ws *WebServer, days, users int) {
	t.Helper()
	s := ws.loadPaygSettings()
	s.PanelDurationDays, s.PanelMaxUsers = days, users
	if err := ws.savePaygSettings(s); err != nil {
		t.Fatal(err)
	}
}

func pocBuyPanel(t *testing.T, rt *salesBotRuntime, tgID int64) *database.Reseller {
	t.Helper()
	u := &salesBotUser{ID: tgID, WalletBalance: 1000000}
	rt.state.Users[fmt.Sprint(tgID)] = u
	order, _, _, err := rt.createPanelOrder(u, "panel", 10000, "wallet", "", "")
	if err != nil {
		t.Fatalf("buy panel: %v", err)
	}
	if order.Status != "approved" {
		t.Fatalf("panel order not approved: %+v", order)
	}
	panel := rt.ws.resellerByTelegramID(tgID)
	if panel == nil {
		t.Fatal("panel not provisioned")
	}
	r19Node(t, rt.ws, "gw-"+panel.ID, panel.ID, "n-"+panel.ID)
	return panel
}

func pocCreate(t *testing.T, ws *WebServer, panel *database.Reseller, name string, now int64) error {
	t.Helper()
	r19Node(t, ws, "gw-"+panel.ID, panel.ID, "n-"+panel.ID)
	_, err := ws.createResellerClient(panel, resellerClientInput{Name: name, Days: 30}, now)
	return err
}

func TestPanelOfferPurchaseSetsCapsAndEnforces(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pocSetOffer(t, ws, 30, 2)
	rt := pocRuntime(ws, now)
	panel := pocBuyPanel(t, rt, 1001)
	if panel.MaxUsers != 2 || !panel.UserCapEnforced {
		t.Fatalf("offer cap not landed: %+v", panel)
	}
	if panel.PanelOfferExpiresAt < now+29*86400 || panel.PanelOfferExpiresAt > now+31*86400 {
		t.Fatalf("offer duration not landed: %d (now %d)", panel.PanelOfferExpiresAt, now)
	}
	// Create up to the cap, then the next one is refused with the
	// cap number in the message.
	if err := pocCreate(t, ws, panel, "u1", now); err != nil {
		t.Fatal(err)
	}
	c2, err := ws.createResellerClient(panel, resellerClientInput{Name: "u2", Days: 30}, now)
	if err != nil {
		t.Fatal(err)
	}
	// User expiry never outlives the purchased duration.
	if c2.ExpiresAt.Unix() > panel.PanelOfferExpiresAt {
		t.Fatalf("client expiry %d past panel offer end %d", c2.ExpiresAt.Unix(), panel.PanelOfferExpiresAt)
	}
	err = pocCreate(t, ws, panel, "u3", now)
	if err == nil || !strings.Contains(err.Error(), "حداکثر 2 کاربر") {
		t.Fatalf("over-cap create: %v", err)
	}
	// Admin route (same create path) refuses too.
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)
	w := mtReq(t, h, http.MethodPost, "/api/resellers/"+panel.ID+"/clients",
		`{"name":"u4","days":30}`, admin)
	if w.Code == http.StatusOK || !strings.Contains(w.Body.String(), "حداکثر 2 کاربر") {
		t.Fatalf("admin over-cap create: %d %s", w.Code, w.Body.String())
	}
	// Reseller-bot order gate refuses at the cap before money moves.
	ws.salesScope = panel.ID
	plan := service.SalesPlan{ID: "p1", ProfilePlan: "gaming", Days: 30, Price: 50000, Enabled: true}
	buyer := &salesBotUser{ID: 777, WalletBalance: 1000000}
	rt.state.Users["777"] = buyer
	if _, _, _, err := rt.createPlanOrder(buyer, "new", plan, "", "", "wallet", "", ""); err == nil {
		t.Fatal("reseller bot sold past the user cap")
	}
	ws.salesScope = ""
	// Deleting a user frees a slot.
	if err := ws.db.DeleteClient(c2.ID); err != nil {
		t.Fatal(err)
	}
	if err := pocCreate(t, ws, panel, "u5", now); err != nil {
		t.Fatalf("create after delete: %v", err)
	}
}

func TestPanelOfferRenewalLowerAndHigherCap(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pocSetOffer(t, ws, 30, 3)
	rt := pocRuntime(ws, now)
	panel := pocBuyPanel(t, rt, 1002)
	for _, name := range []string{"a", "b", "c"} {
		if err := pocCreate(t, ws, panel, name, now); err != nil {
			t.Fatal(err)
		}
	}
	firstEnd := panel.PanelOfferExpiresAt
	// Renew under a smaller cap: existing users stay, creates block,
	// duration extends from the current end (no paid time lost).
	pocSetOffer(t, ws, 10, 1)
	panel = pocBuyPanel(t, rt, 1002)
	if panel.MaxUsers != 1 {
		t.Fatalf("renewal cap=%d, want 1", panel.MaxUsers)
	}
	if panel.PanelOfferExpiresAt != firstEnd+10*86400 {
		t.Fatalf("renewal end=%d, want %d", panel.PanelOfferExpiresAt, firstEnd+10*86400)
	}
	clients, _ := ws.db.ListClientsRaw()
	owned := 0
	for _, c := range clients {
		if c.OwnerResellerID == panel.ID {
			owned++
		}
	}
	if owned != 3 {
		t.Fatalf("users above lowered cap were removed: %d", owned)
	}
	if err := pocCreate(t, ws, panel, "d", now); err == nil {
		t.Fatal("create above lowered cap accepted")
	}
	// Renew under a bigger cap: creates open again.
	pocSetOffer(t, ws, 10, 5)
	panel = pocBuyPanel(t, rt, 1002)
	if panel.MaxUsers != 5 {
		t.Fatalf("upgrade cap=%d, want 5", panel.MaxUsers)
	}
	if err := pocCreate(t, ws, panel, "d", now); err != nil {
		t.Fatalf("create after upgrade: %v", err)
	}
	// Idempotent: re-applying the same order does not extend twice.
	order := &salesBotOrder{ID: panel.PanelOfferOrderID, PanelOfferSnapshot: true,
		PanelDurationDays: 10, PanelMaxUsers: 5}
	again, err := ws.applyPanelOffer(panel.ID, order, now)
	if err != nil {
		t.Fatal(err)
	}
	if again.PanelOfferExpiresAt != panel.PanelOfferExpiresAt {
		t.Fatalf("re-apply extended duration: %d -> %d", panel.PanelOfferExpiresAt, again.PanelOfferExpiresAt)
	}
}

func TestPanelOfferUnlimitedAndLegacyPreserved(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	// Unlimited offer: no duration, no cap.
	pocSetOffer(t, ws, 0, 0)
	rt := pocRuntime(ws, now)
	panel := pocBuyPanel(t, rt, 1003)
	if panel.MaxUsers != 0 || panel.PanelOfferExpiresAt != 0 {
		t.Fatalf("unlimited offer landed caps: %+v", panel)
	}
	for i := 0; i < 4; i++ {
		if err := pocCreate(t, ws, panel, fmt.Sprint("u", i), now); err != nil {
			t.Fatal(err)
		}
	}
	// Legacy PAYG panel with a leftover MaxUsers but no enforced
	// mark keeps its historical uncapped behaviour...
	legacy := mtCreateReseller(t, ws, "legacy-payg", database.NodeModeOwn, database.BillingPayg, 1)
	if _, _, err := ws.creditResellerWallet(legacy.ID, 100000, "test", "poc-legacy", now, ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := pocCreate(t, ws, legacy, fmt.Sprint("l", i), now); err != nil {
			t.Fatalf("legacy PAYG suddenly capped: %v", err)
		}
	}
	// ...until an explicit admin max_users edit enforces it.
	if err := ws.updateReseller(legacy, resellerInput{MaxUsers: 2}, now,
		map[string]bool{"max_users": true}); err != nil {
		t.Fatal(err)
	}
	fresh, _ := ws.db.GetReseller(legacy.ID)
	if !fresh.UserCapEnforced || fresh.MaxUsers != 2 {
		t.Fatalf("admin cap not enforced: %+v", fresh)
	}
	if err := pocCreate(t, ws, fresh, "l4", now); err == nil {
		t.Fatal("create above admin-enforced cap accepted")
	}
}

func TestPanelTrialCapsAndConversion(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pocSetOffer(t, ws, 30, 2)
	rt := pocRuntime(ws, now)
	u := &salesBotUser{ID: 1004, WalletBalance: 1000000}
	rt.state.Users["1004"] = u
	if _, _, _, err := rt.createPanelOrder(u, "panel_trial", 0, "free", "", ""); err != nil {
		t.Fatal(err)
	}
	panel := ws.resellerByTelegramID(1004)
	if panel.MaxUsers != 5 {
		t.Fatalf("trial cap=%d, want 5", panel.MaxUsers)
	}
	wallet, _ := ws.db.GetResellerWallet(panel.ID)
	if wallet.BillingMode != database.BillingTrial ||
		wallet.TrialEndsAt < now+23*3600 || wallet.TrialEndsAt > now+25*3600 {
		t.Fatalf("trial not 1 day: %+v", wallet)
	}
	for i := 0; i < 5; i++ {
		if err := pocCreate(t, ws, panel, fmt.Sprint("t", i), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := pocCreate(t, ws, panel, "t6", now); err == nil {
		t.Fatal("trial over-cap create accepted")
	}
	// Buying the panel converts the trial and lands the offer caps
	// (2 users): the 5 existing users stay, creates block.
	panel = pocBuyPanel(t, rt, 1004)
	if panel.MaxUsers != 2 || !panel.UserCapEnforced || panel.PanelOfferExpiresAt <= now {
		t.Fatalf("offer caps after trial conversion: %+v", panel)
	}
	wallet, _ = ws.db.GetResellerWallet(panel.ID)
	if wallet.BillingMode != database.BillingPayg {
		t.Fatalf("not converted to PAYG: %+v", wallet)
	}
	if err := pocCreate(t, ws, panel, "t7", now); err == nil {
		t.Fatal("create above offer cap after conversion accepted")
	}
}

func TestPanelOfferDurationExpiryStopsServiceAndBilling(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pocSetOffer(t, ws, 1, 0)
	rt := pocRuntime(ws, now)
	panel := pocBuyPanel(t, rt, 1005)
	if err := pocCreate(t, ws, panel, "u1", now); err != nil {
		t.Fatal(err)
	}
	// Move the offer end into the past.
	if err := ws.db.MutateReseller(panel.ID, func(r *database.Reseller) error {
		r.PanelOfferExpiresAt = now - 3600
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fresh, _ := ws.db.GetReseller(panel.ID)
	wallet, active := ws.resellerWalletState(fresh, now, false)
	if active {
		t.Fatal("expired offer still service-active")
	}
	// No accrual past the offer end.
	before := wallet.BalanceMicro
	billed, err := ws.billResellerWallet(panel.ID, now+7200)
	if err != nil {
		t.Fatal(err)
	}
	if billed.BalanceMicro != before {
		t.Fatalf("billed past offer end: %d -> %d", before, billed.BalanceMicro)
	}
	// New creates refuse with the duration message, not wallet-empty.
	err = pocCreate(t, ws, fresh, "u2", now)
	if err == nil || !strings.Contains(err.Error(), "مدت پنل شما تمام شده است") {
		t.Fatalf("create after duration end: %v", err)
	}
	// Renewal restarts the duration from now.
	panel = pocBuyPanel(t, rt, 1005)
	if panel.PanelOfferExpiresAt < now+23*3600 {
		t.Fatalf("renewal did not restart duration: %d", panel.PanelOfferExpiresAt)
	}
	if err := pocCreate(t, ws, panel, "u2", now); err != nil {
		t.Fatalf("create after renewal: %v", err)
	}
}

func TestPanelOfferSnapshotAndValidation(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	// Strict numeric validation on every save surface.
	for _, bad := range []paygSettings{
		{PanelDurationDays: -1}, {PanelDurationDays: maxPanelDurationDays + 1},
		{PanelMaxUsers: -1}, {PanelMaxUsers: maxPanelMaxUsers + 1},
	} {
		s := ws.loadPaygSettings()
		s.PanelDurationDays, s.PanelMaxUsers = bad.PanelDurationDays, bad.PanelMaxUsers
		if err := ws.savePaygSettings(s); err == nil {
			t.Fatalf("invalid offer caps saved: %+v", bad)
		}
	}
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)
	w := mtReq(t, h, http.MethodPost, "/api/payg/settings",
		`{"panel_duration_days":-5,"panel_max_users":10}`, admin)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("payg settings route accepted negative duration: %d %s", w.Code, w.Body.String())
	}
	// Snapshot: caps at order creation win over a later admin edit.
	pocSetOffer(t, ws, 30, 2)
	rt := pocRuntime(ws, now)
	u := &salesBotUser{ID: 1006, WalletBalance: 0}
	rt.state.Users["1006"] = u
	// Card order stays pending until approval.
	rt.cfg.CardNumber = "6037991234567890"
	order, _, _, err := rt.createPanelOrder(u, "panel", 10000, "card", "", "receipt")
	if err != nil {
		t.Fatal(err)
	}
	pocSetOffer(t, ws, 1, 99)
	if err := rt.settlePanelOrder(order); err != nil {
		t.Fatal(err)
	}
	panel := ws.resellerByTelegramID(1006)
	if panel.MaxUsers != 2 || panel.PanelOfferExpiresAt < now+29*86400 {
		t.Fatalf("snapshot caps not applied: %+v", panel)
	}
}

func TestPanelOfferBuyerDisplay(t *testing.T) {
	if got := panelOfferLabel("fa", 30, 50); got != "مدت: 30 روز · سقف کاربر: 50 کاربر" {
		t.Fatalf("fa label: %q", got)
	}
	if got := panelOfferLabel("fa", 0, 0); !strings.Contains(got, "نامحدود") {
		t.Fatalf("fa unlimited label: %q", got)
	}
	if got := panelOfferLabel("en", 30, 50); got != "Duration: 30 day(s) · User cap: 50 user(s)" {
		t.Fatalf("en label: %q", got)
	}
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pocSetOffer(t, ws, 30, 2)
	rt := pocRuntime(ws, now)
	panel := pocBuyPanel(t, rt, 1007)
	// Delivery card carries both caps.
	delivery := rt.panelDeliveryText("fa", panel, "")
	if !strings.Contains(delivery, "سقف کاربر: 2 کاربر") {
		t.Fatalf("delivery card missing caps:\n%s", delivery)
	}
	// Mini-app state carries offer + current caps.
	u := &salesBotUser{ID: 1007}
	state := rt.miniAppState(u)
	panelState, _ := state["panel"].(map[string]any)
	if panelState["duration_days"] != 30 || panelState["max_users"] != 2 ||
		panelState["current_max_users"] != 2 || panelState["trial_max_users"] != 5 {
		t.Fatalf("miniapp panel state: %+v", panelState)
	}
	// The mini-app page renders the caps line + renewal toggle.
	page := miniAppHTML
	for _, want := range []string{"panelCapsText", "panelRenewToggle", "مدت: {duration} · سقف کاربر: {cap}",
		"Duration: {duration} · User cap: {cap}"} {
		if !strings.Contains(page, want) {
			t.Fatalf("miniapp page missing %q", want)
		}
	}
}

func TestPanelOfferCapRace(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pocSetOffer(t, ws, 30, 3)
	rt := pocRuntime(ws, now)
	panel := pocBuyPanel(t, rt, 1008)
	const attempts = 12
	var wg sync.WaitGroup
	results := make(chan error, attempts)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := ws.createResellerClient(panel,
				resellerClientInput{Name: fmt.Sprint("r", i), Days: 30}, now)
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)
	ok := 0
	for err := range results {
		if err == nil {
			ok++
		}
	}
	if ok != 3 {
		t.Fatalf("race created %d users, cap is 3", ok)
	}
}

// In-bot admin adds a panel product (master bot shop screen):
// first the model choice (Pay as you go / دستی, neither
// preselected), then that model's form.
func TestPanelOfferInBotAdmin(t *testing.T) {
	h := newShopHarness(t)
	h.cb(111, "admin", "adm:shop")
	if btn := h.fake.callbackDataIn(111, "adm:paneloffer"); btn == "" {
		t.Fatal("panel products button missing in shop admin")
	}
	h.cb(111, "admin", "adm:paneloffer")
	if btn := h.fake.callbackDataIn(111, "adm:panelproduct:payg"); btn == "" {
		t.Fatal("Pay as you go choice missing in add-product screen")
	}
	if btn := h.fake.callbackDataIn(111, "adm:panelproduct:manual"); btn == "" {
		t.Fatal("manual (دستی) choice missing in add-product screen")
	}
	h.cb(111, "admin", "adm:panelproduct:payg")
	h.msg(111, "admin", "-5") // invalid: re-prompt, nothing saved
	if got := h.ws.loadPaygSettings(); len(panelProductsOf(got)) != 1 {
		t.Fatalf("invalid duration saved a product: %+v", got.PanelProducts)
	}
	h.msg(111, "admin", "30")
	h.msg(111, "admin", "50")
	got := h.ws.loadPaygSettings()
	found := false
	for _, p := range panelProductsOf(got) {
		if p.BillingMode == database.BillingPayg && p.DurationDays == 30 && p.MaxUsers == 50 {
			found = true
		}
	}
	if !found {
		t.Fatalf("in-bot admin products = %+v, want a payg 30 days / 50 users product", got.PanelProducts)
	}
}
