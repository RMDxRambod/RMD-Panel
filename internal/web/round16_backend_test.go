package web

// Round 16 backend regressions (web surface). Item numbers refer
// to the round-16 audit list.

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

const r16GB = int64(1024 * 1024 * 1024)

func r16ManualPanel(t *testing.T, ws *WebServer, username string, tgID int64, now int64) *database.Reseller {
	t.Helper()
	panel, err := ws.createReseller(resellerInput{
		Username: username, Password: testAdminPassword,
		BillingMode: database.BillingManual, DurationDays: 30,
		MaxUsers: 5, TrafficCapGB: 10,
		TelegramUserID: fmt.Sprint(tgID),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	r19Node(t, ws, "gw-"+panel.ID, panel.ID, "n-"+panel.ID)
	return panel
}

func r16Wallet(t *testing.T, ws *WebServer, id string) *database.ResellerWallet {
	t.Helper()
	w, err := ws.db.GetResellerWallet(id)
	if err != nil || w == nil {
		t.Fatalf("wallet %s: %v", id, err)
	}
	return w
}

// Item 1: resetting or deleting a user before the next manual
// sync must not gift the delta since the last sync.
func TestRound16ManualResetDeleteBeforeSync(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	panel := r16ManualPanel(t, ws, "r16manual1", 16001, now)
	client, err := ws.createResellerClient(panel, resellerClientInput{Name: "u1", Days: 30}, now)
	if err != nil {
		t.Fatal(err)
	}
	pmSetClientUsed(t, ws, client.ID, 6)
	if _, err := ws.billResellerWallet(panel.ID, now); err != nil {
		t.Fatal(err)
	}
	if got := r16Wallet(t, ws, panel.ID).ManualTrafficUsedBytes; got != 6*r16GB {
		t.Fatalf("used after sync = %d, want 6GB", got)
	}
	// 3 more GB, no sync, then reset: the delta must fold first.
	pmSetClientUsed(t, ws, client.ID, 9)
	if err := ws.clients.ResetClientTraffic(client.ID); err != nil {
		t.Fatal(err)
	}
	if got := r16Wallet(t, ws, panel.ID).ManualTrafficUsedBytes; got != 9*r16GB {
		t.Fatalf("used after reset-before-sync = %d, want 9GB (delta gifted?)", got)
	}
	// 2 more GB post-reset, no sync, then delete: same rule, and
	// the cap (10GB) is now spent so the panel suspends.
	pmSetClientUsed(t, ws, client.ID, 2)
	if err := ws.deleteAdminClient(client.ID); err != nil {
		t.Fatal(err)
	}
	w := r16Wallet(t, ws, panel.ID)
	if w.ManualTrafficUsedBytes != 11*r16GB {
		t.Fatalf("used after delete-before-sync = %d, want 11GB", w.ManualTrafficUsedBytes)
	}
	if !w.Suspended {
		t.Fatal("manual panel over cap not suspended after delete fold")
	}
}

// Item 2: a panel order settles into the snapshotted panel only —
// deleted or moved panels refuse instead of creating a fresh
// panel or renewing a different one.
func TestRound16PanelOrderTargetSnapshot(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pmSetProducts(t, ws, []panelProduct{pmManualProduct()})
	rt := pocRuntime(ws, now)
	panel := r16ManualPanel(t, ws, "r16target", 16002, now)
	endBefore := panel.PanelOfferExpiresAt

	mkOrder := func(planID string, tgID int64) *salesBotOrder {
		return &salesBotOrder{
			ID: sbRandomHex(8), Kind: "panel", TelegramUserID: tgID,
			PlanID: planID, Price: 100000, Status: "pending",
			PanelOfferSnapshot: true, PanelProductID: "manual-30",
			PanelBillingMode:  database.BillingManual,
			PanelDurationDays: 30, PanelMaxUsers: 2, PanelTrafficCapGB: 10,
			CreatedAt: now, UpdatedAt: now,
		}
	}
	// Moved: the snapshotted panel no longer carries the buyer.
	if _, _, err := rt.provisionPanel(mkOrder(panel.ID, 99999), false); err == nil ||
		!strings.Contains(err.Error(), "panel moved") {
		t.Fatalf("moved panel settle: %v", err)
	}
	if fresh, _ := ws.db.GetReseller(panel.ID); fresh.PanelOfferExpiresAt != endBefore {
		t.Fatal("moved panel was renewed")
	}
	// No snapshot + panel created after the order: adopted and
	// pinned (the fresh-panel settle that lost its snapshot).
	adopt := mkOrder("", 16002)
	adopt.CreatedAt = panel.CreatedAt - 3600
	got, _, err := rt.provisionPanel(adopt, false)
	if err != nil || got == nil || got.ID != panel.ID || adopt.PlanID != panel.ID {
		t.Fatalf("created-after-order panel not adopted/pinned: %v %+v plan=%q", err, got, adopt.PlanID)
	}
	old := mkOrder("", 16002)
	old.CreatedAt = now + 3600 // panel predates this order
	if _, _, err := rt.provisionPanel(old, false); err == nil ||
		!strings.Contains(err.Error(), "panel moved") {
		t.Fatalf("pre-existing assigned panel settle: %v", err)
	}
	// Deleted: refuse, never create a fresh panel.
	if err := ws.db.DeleteResellerWallet(panel.ID); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.DeleteReseller(panel.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rt.provisionPanel(mkOrder(panel.ID, 16002), false); err == nil ||
		!strings.Contains(err.Error(), "panel not found") {
		t.Fatalf("deleted panel settle: %v", err)
	}
	if got := ws.resellerByTelegramID(16002); got != nil {
		t.Fatalf("fresh panel created for deleted-panel order: %+v", got)
	}
}

// Item 3: rejecting a partially settled panel order is refused —
// no refund on top of a landed extension.
func TestRound16RejectPartialPanelSettleRefused(t *testing.T) {
	h := newShopHarness(t)
	ws := h.ws
	now := time.Now().Unix()
	pmSetProducts(t, ws, []panelProduct{pmManualProduct()})
	rt := pocRuntime(ws, now)
	panel := pmBuy(t, rt, 16003, "manual-30", 100000)
	endBefore := panel.PanelOfferExpiresAt

	// A second manual order whose offer already landed (partial
	// settle: a later step failed, order back to pending, paid).
	order := &salesBotOrder{
		ID: sbRandomHex(8), Kind: "panel", TelegramUserID: 16003,
		PlanID: panel.ID, Price: 100000, Status: "pending", Paid: true,
		PanelOfferSnapshot: true, PanelProductID: "manual-30",
		PanelBillingMode:  database.BillingManual,
		PanelDurationDays: 30, PanelMaxUsers: 2, PanelTrafficCapGB: 10,
		CreatedAt: now, UpdatedAt: now,
	}
	if _, err := ws.applyPanelOffer(panel.ID, order, now); err != nil {
		t.Fatal(err)
	}
	fresh, _ := ws.db.GetReseller(panel.ID)
	if fresh.PanelOfferExpiresAt <= endBefore {
		t.Fatal("offer did not land for partial-settle setup")
	}
	if !ws.panelOrderPartiallySettled(order) {
		t.Fatal("partial settle not detected")
	}
	rt.state.Orders[order.ID] = order
	u := rt.state.Users["16003"]
	balanceBefore := u.WalletBalance
	rt.decideOrder(111, &tgCallback{ID: "cb-r16", From: &tgUser{ID: 111}},
		"ord:rj:"+order.ID+":1")
	if order.Status != "pending" {
		t.Fatalf("partially settled order status = %q, want pending (reject refused)", order.Status)
	}
	if u.WalletBalance != balanceBefore {
		t.Fatalf("buyer refunded on top of landed extension: %d -> %d", balanceBefore, u.WalletBalance)
	}
}

// Item 4: a manual renewal on a just-disabled panel refuses
// inside the cap lock; the term does not move.
func TestRound16ManualRenewalDisabledPanel(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	panel := r16ManualPanel(t, ws, "r16disabled", 16004, now)
	disabled := false
	if err := ws.updateReseller(panel, resellerInput{Enabled: &disabled}, now,
		map[string]bool{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	order := &salesBotOrder{
		ID: sbRandomHex(8), Kind: "panel", TelegramUserID: 16004,
		PlanID: panel.ID, Price: 100000, Status: "pending",
		PanelOfferSnapshot: true, PanelBillingMode: database.BillingManual,
		PanelDurationDays: 30, PanelMaxUsers: 2, PanelTrafficCapGB: 10,
		CreatedAt: now, UpdatedAt: now,
	}
	if _, err := ws.applyPanelOffer(panel.ID, order, now); err == nil ||
		!strings.Contains(err.Error(), "disabled") {
		t.Fatalf("manual renewal on disabled panel: %v", err)
	}
	fresh, _ := ws.db.GetReseller(panel.ID)
	if fresh.PanelOfferExpiresAt != panel.PanelOfferExpiresAt {
		t.Fatal("disabled panel term extended")
	}
}

// Item 5: a failed credit after manual->PAYG conversion rolls
// the conversion back; trial caps lift only after the offer lands.
func TestRound16ConversionRollbackOnCreditFailure(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	panel := r16ManualPanel(t, ws, "r16convert", 16005, now)
	// Amount past the credit cap: conversion runs, credit refuses.
	if _, err := ws.creditEnabledPanelWalletOpts(panel.ID, paygMaxAmountToman+1,
		"panel_purchase", "r16-order", now, "test", false, true); err == nil {
		t.Fatal("over-cap credit accepted")
	}
	w := r16Wallet(t, ws, panel.ID)
	if w.BillingMode != database.BillingManual {
		t.Fatalf("free conversion left behind: mode=%q", w.BillingMode)
	}
	fresh, _ := ws.db.GetReseller(panel.ID)
	if fresh.TrafficCapBytes != 10*r16GB {
		t.Fatalf("traffic cap not restored: %d", fresh.TrafficCapBytes)
	}
}

// Item 6: the purchased offer end bounds the gateway config
// cache exactly like a legacy expiry.
func TestRound16OfferExpiryBoundsGatewayCache(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	panel, err := ws.createReseller(resellerInput{
		Username: "r16offer", Password: testAdminPassword,
		BillingMode:         database.BillingPayg,
		PanelOfferExpiresAt: now + 3600,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	_ = panel
	gw := &database.Gateway{
		ID: "gw-r16", Name: "gw", Enabled: true,
		ApprovalStatus: database.GatewayApproved, ConfigVersion: 1,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := ws.db.SaveGateway(*gw); err != nil {
		t.Fatal(err)
	}
	_, boundary, err := ws.gatewayConfigErrBoundary(gw, now)
	if err != nil {
		t.Fatal(err)
	}
	if boundary > now+3600 {
		t.Fatalf("cache boundary = %d, want <= offer end %d", boundary, now+3600)
	}
}

// Item 7: a manual renewal through the public API honours
// Idempotency-Key — a retry replays, the term extends once.
func TestRound16PublicManualRenewalIdempotent(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	w := pubReq(t, h, "POST", "/api/v2/resellers",
		`{"username":"r16pub","password":"StrongPass1!","billing_mode":"manual","duration_days":30,"max_users":5,"traffic_cap_gb":10}`,
		pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	id, _ := pubData(t, w)["id"].(string)
	before, _ := ws.db.GetReseller(id)
	hdr := map[string]string{"Idempotency-Key": "r16-renew-1"}
	body := `{"billing_mode":"manual","duration_days":30,"traffic_cap_gb":10}`
	for i := 0; i < 2; i++ {
		w = pubReq(t, h, "PATCH", "/api/v2/resellers/"+id, body, pubMasterKey, hdr)
		if w.Code != http.StatusOK {
			t.Fatalf("renew %d = %d %s", i, w.Code, w.Body.String())
		}
	}
	if w.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatal("renewal retry was not replayed")
	}
	after, _ := ws.db.GetReseller(id)
	if after.PanelOfferExpiresAt != before.PanelOfferExpiresAt+30*86400 {
		t.Fatalf("term extended to %d, want exactly one renewal from %d",
			after.PanelOfferExpiresAt, before.PanelOfferExpiresAt)
	}
}

// Item 8: TelegramUserID is unique across panels on create and
// update, and must be numeric.
func TestRound16TelegramUserIDUnique(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r16ManualPanel(t, ws, "r16tg1", 16008, now)
	if _, err := ws.createReseller(resellerInput{
		Username: "r16tg2", Password: testAdminPassword,
		BillingMode: database.BillingPayg, TelegramUserID: "16008",
	}, now); err == nil {
		t.Fatal("duplicate telegram_user_id accepted on create")
	}
	other, err := ws.createReseller(resellerInput{
		Username: "r16tg3", Password: testAdminPassword,
		BillingMode: database.BillingPayg,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.updateReseller(other, resellerInput{TelegramUserID: "16008"}, now,
		map[string]bool{"telegram_user_id": true}); err == nil {
		t.Fatal("duplicate telegram_user_id accepted on update")
	}
	if err := ws.updateReseller(other, resellerInput{TelegramUserID: "@buyer"}, now,
		map[string]bool{"telegram_user_id": true}); err == nil {
		t.Fatal("non-numeric telegram_user_id accepted")
	}
}

// Items 9+11: the list view is grouped (correct counts/usage for
// every panel from one sweep) and a manual renewal's carry reads
// the folded accumulator, so unsynced consumption is not free.
func TestRound16ListViewAndRenewalCarry(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	var panels []*database.Reseller
	for i := 0; i < 3; i++ {
		panel := r16ManualPanel(t, ws, fmt.Sprintf("r16list%d", i), int64(16010+i), now)
		client, err := ws.createResellerClient(panel, resellerClientInput{Name: "u1", Days: 30}, now)
		if err != nil {
			t.Fatal(err)
		}
		pmSetClientUsed(t, ws, client.ID, float64(i+1))
		panels = append(panels, panel)
	}
	all, err := ws.db.ListResellers()
	if err != nil {
		t.Fatal(err)
	}
	views := ws.viewResellers(all, now)
	if len(views) != 3 {
		t.Fatalf("views = %d, want 3", len(views))
	}
	byID := map[string]resellerView{}
	for _, v := range views {
		byID[v.ID] = v
	}
	for i, panel := range panels {
		v := byID[panel.ID]
		if v.Users != 1 || v.ManualTrafficUsedBytes != int64(i+1)*r16GB ||
			v.BillingMode != database.BillingManual || !v.ServiceActive {
			t.Fatalf("list view for panel %d = users %d used %d mode %q active %v",
				i, v.Users, v.ManualTrafficUsedBytes, v.BillingMode, v.ServiceActive)
		}
	}
	// Renewal carry: panel 0 synced at 1GB; user then consumes to
	// 9GB unsynced. Renewing with a fresh 10GB product must
	// carry only 1GB (10-9), effective cap 11GB.
	panel := panels[0]
	clients, _ := ws.db.ListClientsRaw()
	var clientID string
	for _, c := range clients {
		if c.OwnerResellerID == panel.ID {
			clientID = c.ID
		}
	}
	pmSetClientUsed(t, ws, clientID, 9)
	order := &salesBotOrder{
		ID: sbRandomHex(8), Kind: "panel", TelegramUserID: 16010,
		PlanID: panel.ID, Price: 100000, Status: "pending",
		PanelOfferSnapshot: true, PanelBillingMode: database.BillingManual,
		PanelDurationDays: 30, PanelMaxUsers: 5, PanelTrafficCapGB: 10,
		CreatedAt: now, UpdatedAt: now,
	}
	applied, err := ws.applyPanelOffer(panel.ID, order, now)
	if err != nil {
		t.Fatal(err)
	}
	if applied.TrafficCapBytes != 11*r16GB {
		t.Fatalf("effective cap = %d, want 11GB (carry from folded 9GB)", applied.TrafficCapBytes)
	}
	w := r16Wallet(t, ws, panel.ID)
	if w.ManualTrafficUsedBytes != 0 || w.ManualTrafficSeen[clientID] != 9*r16GB {
		t.Fatalf("accumulator/baseline after renewal: used %d seen %d",
			w.ManualTrafficUsedBytes, w.ManualTrafficSeen[clientID])
	}
	// Retry: neither term nor volume moves again.
	endAfter := applied.PanelOfferExpiresAt
	again, err := ws.applyPanelOffer(panel.ID, order, now)
	if err != nil {
		t.Fatal(err)
	}
	if again.PanelOfferExpiresAt != endAfter || again.TrafficCapBytes != 11*r16GB {
		t.Fatal("renewal retry extended term/volume twice")
	}
}

// Item 12: order view / order.paid payload carries the panel
// product model and caps.
func TestRound16OrderViewPanelSnapshot(t *testing.T) {
	order := &salesBotOrder{
		ID: "ord-r16", Kind: "panel", TelegramUserID: 16012,
		PlanID: "panel-1", Price: 100000, Status: "approved",
		PanelOfferSnapshot: true, PanelProductID: "manual-30",
		PanelBillingMode:  database.BillingManual,
		PanelDurationDays: 30, PanelMaxUsers: 2, PanelTrafficCapGB: 10,
	}
	view := orderView(order)
	for key, want := range map[string]any{
		"panel_reseller_id":    "panel-1",
		"panel_product_id":     "manual-30",
		"panel_billing_mode":   database.BillingManual,
		"panel_duration_days":  30,
		"panel_max_users":      2,
		"panel_traffic_cap_gb": float64(10),
	} {
		if view[key] != want {
			t.Fatalf("order view %s = %v, want %v", key, view[key], want)
		}
	}
}

// Round 16 (front handoff 1): portal.js unlimited quota drops
// aria-valuenow and announces the unlimited word instead.
func TestRound16PortalJSUnlimitedMeter(t *testing.T) {
	js := readAsset(t, "js/portal.js")
	if strings.Contains(js, "meter.setAttribute('aria-valuenow', '0')") {
		t.Fatal("portal.js still announces 0 for unlimited quota")
	}
	for _, want := range []string{
		"meter.removeAttribute('aria-valuenow')",
		"meter.setAttribute('aria-valuetext', unlimited)",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("portal.js misses %q", want)
		}
	}
}

// Round 16 (front handoff 2): miniapp panel-product selection
// restores keyboard focus to the selected option after re-render.
func TestRound16MiniAppPanelProductFocus(t *testing.T) {
	for _, want := range []string{
		"b.dataset.panelProduct===selectedPanelProduct) b.focus()",
		"hand keyboard focus back",
	} {
		if !strings.Contains(miniAppHTML, want) {
			t.Errorf("miniapp page misses %q", want)
		}
	}
}

// Round 16 (front handoff 3): an expired manual panel reads
// expired/renewal in bot + miniapp, and the delivery card for a
// manual (or trial) owner never takes the PAYG balance branch.
func TestRound16ExpiredManualBuyerText(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	panel := r16ManualPanel(t, ws, "r16expired", 16016, now)
	// Lapse the fixed term.
	fresh, _ := ws.db.GetReseller(panel.ID)
	fresh.PanelOfferExpiresAt = now - 3600
	if err := ws.db.SaveReseller(*fresh); err != nil {
		t.Fatal(err)
	}
	rt := pocRuntime(ws, now)
	text := rt.panelDeliveryText("fa", fresh, "")
	if !strings.Contains(text, "منقضی شده (نیاز به تمدید)") {
		t.Fatalf("expired manual delivery lacks expired wording:\n%s", text)
	}
	for _, banned := range []string{"تا وقتی موجودی هست", "موجودی پنل", "ساعتی از موجودی"} {
		if strings.Contains(text, banned) {
			t.Fatalf("expired manual delivery carries PAYG wording %q:\n%s", banned, text)
		}
	}
	if !strings.Contains(text, "نوع پنل: <b>دستی</b>") {
		t.Fatalf("manual owner delivery lost manual type:\n%s", text)
	}
	// Label unit: PAYG keeps no-fixed-end, manual expired does not.
	if got := panelCurrentOfferLabel("fa", database.BillingPayg, 0, 0, true); !strings.Contains(got, "تا وقتی موجودی هست") {
		t.Fatalf("PAYG label changed: %s", got)
	}
	if got := panelCurrentOfferLabel("fa", database.BillingManual, 0, 2, true); strings.Contains(got, "موجودی") {
		t.Fatalf("expired manual label still balance-shaped: %s", got)
	}
	// Miniapp mirror carries the expired wording + state flag.
	for _, want := range []string{"panelExpired", "current_expired", "expired && mode"} {
		if !strings.Contains(miniAppHTML, want) {
			t.Errorf("miniapp page misses %q", want)
		}
	}
}
