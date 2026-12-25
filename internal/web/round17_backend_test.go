package web

// Round 17 backend regressions. Item numbers refer to the
// round-17 audit list.

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

func r17User(rt *salesBotRuntime, id int64, balance int64) *salesBotUser {
	u := &salesBotUser{ID: id, WalletBalance: balance}
	rt.state.Users[fmt.Sprint(id)] = u
	return u
}

func r17CheckoutCode(err error) string {
	var ce *checkoutError
	if errors.As(err, &ce) {
		return ce.code
	}
	return fmt.Sprint(err)
}

// Item 1: a card-to-card panel order without a receipt is refused
// (it used to auto-approve in card review mode "none"), the stored
// receipt text is capped at 500 runes, and a receipt file counts.
func TestRound17PanelCardOrderNeedsReceipt(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pmSetProducts(t, ws, []panelProduct{pmManualProduct()})
	rt := pocRuntime(ws, now)
	rt.cfg.CardNumber = "6037991234567890"
	rt.state.Shop.CardReviewMode = "none"

	u := r17User(rt, 17001, 0)
	if _, _, _, err := rt.createPanelOrderProduct(u, "panel", "manual-30",
		100000, "card", "", "   "); r17CheckoutCode(err) != "receipt_required" {
		t.Fatalf("empty-receipt panel card order: %v", err)
	}
	if len(rt.state.Orders) != 0 {
		t.Fatal("empty-receipt order was created")
	}
	// Split wallet+card is refused the same way, before any debit.
	u2 := r17User(rt, 17002, 40000)
	if _, _, _, err := rt.createPanelOrderProduct(u2, "panel", "manual-30",
		100000, "wallet_card", "", ""); r17CheckoutCode(err) != "receipt_required" {
		t.Fatalf("empty-receipt split panel order: %v", err)
	}
	if u2.WalletBalance != 40000 {
		t.Fatal("wallet share debited for a refused order")
	}
	// Long receipt text is stored trimmed and capped at 500 runes.
	u3 := r17User(rt, 17003, 0)
	order, _, _, err := rt.createPanelOrderProduct(u3, "panel", "manual-30",
		100000, "card", "", "  "+strings.Repeat("ر", 700)+"  ")
	if err != nil {
		t.Fatal(err)
	}
	if got := len([]rune(order.ReceiptText)); got != 500 {
		t.Fatalf("receipt stored at %d runes, want 500", got)
	}
	// A receipt photo alone (no text) is a receipt.
	u4 := r17User(rt, 17004, 0)
	order, _, _, err = rt.createPanelOrderProduct(u4, "panel", "manual-30",
		100000, "card", "", "", "file-1", "photo")
	if err != nil || order.ReceiptFileID != "file-1" {
		t.Fatalf("photo-only receipt refused: %v %+v", err, order)
	}
}

// Item 2: forced join is checked at order creation (bot + mini-app
// share these entry points), and an uncheckable membership never
// locks the buyer out.
func TestRound17JoinGateAtOrderCreation(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()

	fake := &joinFake{status: "left"}
	fake.server(t, ws)
	rt := joinRuntime(ws, "@r17chanleft")
	rt.cfg.CardNumber = "6037991234567890"
	u := r17User(rt, 17101, 0)
	if _, _, _, err := rt.createPanelOrder(u, "panel_trial", 0, "free", "", ""); r17CheckoutCode(err) != "join_required" {
		t.Fatalf("panel trial for non-member: %v", err)
	}
	if _, _, _, err := rt.createTopupOrder(u, 50000, "card", "", "receipt"); r17CheckoutCode(err) != "join_required" {
		t.Fatalf("topup for non-member: %v", err)
	}
	if len(rt.state.Orders) != 0 {
		t.Fatal("order created for a known non-member")
	}
	if !rt.joinGateBlocksOrder(17101) {
		t.Fatal("joinGateBlocksOrder false for known non-member")
	}

	// Check failure (channel gone / bot not admin): not blocked.
	fake2 := &joinFake{errDesc: "Bad Request: chat not found"}
	fake2.server(t, ws)
	rt2 := joinRuntime(ws, "@r17changone")
	if rt2.joinGateBlocksOrder(17102) {
		t.Fatal("uncheckable membership locked the buyer out")
	}
	u2 := r17User(rt2, 17102, 0)
	if _, _, _, err := rt2.createPanelOrder(u2, "panel_trial", 0, "free", "", ""); err != nil {
		t.Fatalf("panel trial with uncheckable membership refused: %v", err)
	}
	// Member passes.
	fake3 := &joinFake{status: "member"}
	fake3.server(t, ws)
	rt3 := joinRuntime(ws, "@r17chanmember")
	if rt3.joinGateBlocksOrder(17103) {
		t.Fatal("member blocked at order creation")
	}
}

// Item 3: manual -> PAYG by admin edit clears the stale manual
// term/traffic cap; a new user is not born dead.
func TestRound17ManualToPaygEditClearsStaleCaps(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	panel := r16ManualPanel(t, ws, "r17convert", 17010, now)
	// Expire the manual term in the store.
	stored, _ := ws.db.GetReseller(panel.ID)
	stored.PanelOfferExpiresAt = now - 3600
	if err := ws.db.SaveReseller(*stored); err != nil {
		t.Fatal(err)
	}
	if err := ws.updateReseller(stored,
		resellerInput{BillingMode: database.BillingPayg}, now,
		map[string]bool{"billing_mode": true}); err != nil {
		t.Fatal(err)
	}
	fresh, _ := ws.db.GetReseller(panel.ID)
	if fresh.PanelOfferExpiresAt != 0 || fresh.TrafficCapBytes != 0 {
		t.Fatalf("stale manual caps kept: expires=%d traffic=%d",
			fresh.PanelOfferExpiresAt, fresh.TrafficCapBytes)
	}
	if _, _, err := ws.creditResellerWallet(panel.ID, 100000, "charge", "", now, ""); err != nil {
		t.Fatal(err)
	}
	client, err := ws.createResellerClient(fresh,
		resellerClientInput{Name: "u1", Days: 30}, now)
	if err != nil {
		t.Fatalf("new PAYG user refused after conversion: %v", err)
	}
	if client.ExpiresAt.Unix() <= now {
		t.Fatal("new user born expired after manual->PAYG conversion")
	}
}

// Item 4: panel-sales capacity is reserved at order time; a
// renewal of an existing panel never consumes a seat.
func TestRound17PanelSalesCapReservedAtOrder(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	s := ws.loadPaygSettings()
	s.PanelSalesCap = 1
	if err := ws.savePaygSettings(s); err != nil {
		t.Fatal(err)
	}
	rt := pocRuntime(ws, now)
	rt.cfg.CardNumber = "6037991234567890"
	a := r17User(rt, 17020, 0)
	if _, _, _, err := rt.createPanelOrder(a, "panel", 10000, "card", "", "receipt"); err != nil {
		t.Fatalf("first buyer order: %v", err)
	}
	b := r17User(rt, 17021, 100000)
	if _, _, _, err := rt.createPanelOrder(b, "panel", 10000, "wallet", "", ""); r17CheckoutCode(err) != "panel_cap_reached" {
		t.Fatalf("second buyer for the last seat: %v", err)
	}
	if b.WalletBalance != 100000 {
		t.Fatal("second buyer was charged for a seat that does not exist")
	}

	// Renewal stays free at the cap.
	ws2, _, cleanup2 := setupTestWebServer(t)
	defer cleanup2()
	s2 := ws2.loadPaygSettings()
	s2.PanelSalesCap = 1
	if err := ws2.savePaygSettings(s2); err != nil {
		t.Fatal(err)
	}
	rt2 := pocRuntime(ws2, now)
	owner := r17User(rt2, 17022, 1000000)
	if _, _, _, err := rt2.createPanelOrder(owner, "panel", 10000, "wallet", "", ""); err != nil {
		t.Fatalf("owner first buy: %v", err)
	}
	if _, _, _, err := rt2.createPanelOrder(owner, "panel", 10000, "wallet", "", ""); err != nil {
		t.Fatalf("owner renewal at cap refused: %v", err)
	}
	late := r17User(rt2, 17023, 100000)
	if _, _, _, err := rt2.createPanelOrder(late, "panel_trial", 0, "free", "", ""); r17CheckoutCode(err) != "panel_cap_reached" {
		t.Fatalf("trial past cap: %v", err)
	}
}

// Item 5: a dashboard manual renewal with an idempotency key
// applies once — double-click/retry extends neither term nor
// volume again. A different key is a new renewal.
func TestRound17ManualRenewalIdempotent(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	panel := r16ManualPanel(t, ws, "r17renew", 17030, now)
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)
	body := `{"billing_mode":"manual","duration_days":30,"traffic_cap_gb":10,"idempotency_key":"r17-renew-1"}`
	for i := 0; i < 2; i++ {
		w := mtReq(t, h, http.MethodPut, "/api/resellers/"+panel.ID, body, admin)
		if w.Code != http.StatusOK {
			t.Fatalf("renewal %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	fresh, _ := ws.db.GetReseller(panel.ID)
	wantExpiry := panel.PanelOfferExpiresAt + 30*86400
	if fresh.PanelOfferExpiresAt != wantExpiry {
		t.Fatalf("term extended twice: got %d want %d", fresh.PanelOfferExpiresAt, wantExpiry)
	}
	// Unconsumed carry (10GB) + new cap (10GB), granted once.
	if fresh.TrafficCapBytes != 20*r16GB {
		t.Fatalf("volume granted twice: cap=%d want 20GB", fresh.TrafficCapBytes)
	}
	// Same key straight through updateReseller (no HTTP replay):
	// still one application.
	if err := ws.updateReseller(fresh, resellerInput{
		BillingMode: database.BillingManual, DurationDays: 30,
		TrafficCapGB: 10, IdempotencyKey: "r17-renew-1",
	}, now, map[string]bool{"billing_mode": true, "duration_days": true,
		"traffic_cap_gb": true, "idempotency_key": true}); err != nil {
		t.Fatal(err)
	}
	fresh, _ = ws.db.GetReseller(panel.ID)
	if fresh.PanelOfferExpiresAt != wantExpiry || fresh.TrafficCapBytes != 20*r16GB {
		t.Fatalf("direct retry re-applied renewal: expires=%d cap=%d",
			fresh.PanelOfferExpiresAt, fresh.TrafficCapBytes)
	}
	// A new key renews again for real.
	body2 := `{"billing_mode":"manual","duration_days":30,"traffic_cap_gb":10,"idempotency_key":"r17-renew-2"}`
	w := mtReq(t, h, http.MethodPut, "/api/resellers/"+panel.ID, body2, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("second renewal: %d %s", w.Code, w.Body.String())
	}
	fresh, _ = ws.db.GetReseller(panel.ID)
	if fresh.PanelOfferExpiresAt != wantExpiry+30*86400 {
		t.Fatalf("new-key renewal did not extend: %d", fresh.PanelOfferExpiresAt)
	}
}

// Items 6+9: node rotation is bound to an active new_token
// reinstall (one mint) or a cooldown; disabled gateways refuse
// reinstall and rotation.
func TestRound17RotationBoundAndDisabled(t *testing.T) {
	now := time.Now().Unix()
	g := &database.Gateway{Enabled: true, ApprovalStatus: database.GatewayApproved,
		CredentialHash: "h", CredentialRotatedAt: now - 60}
	if nodeRotationMintAllowed(g, now) {
		t.Fatal("second rotation inside cooldown allowed")
	}
	g.ReinstallID, g.ReinstallState = "r1", "pending"
	g.ReinstallNewToken = true
	g.ReinstallRequestedAt = now - 30
	g.ReinstallExpiresAt = now + 600
	if !nodeRotationMintAllowed(g, now) {
		t.Fatal("reinstall new_token rotation refused")
	}
	g.CredentialRotatedAt = now - 10 // minted for this request already
	if nodeRotationMintAllowed(g, now) {
		t.Fatal("second mint for one reinstall request allowed")
	}
	g2 := &database.Gateway{Enabled: true, CredentialRotatedAt: now - nodeRotationCooldownSeconds - 1}
	if !nodeRotationMintAllowed(g2, now) {
		t.Fatal("manual installer rotation after cooldown refused")
	}

	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	gw, _, err := ws.createGateway(gatewayInput{Name: "r17-disabled"}, "", now)
	if err != nil {
		t.Fatal(err)
	}
	gw.ApprovalStatus = database.GatewayApproved
	gw.CredentialHash = nodeSecretHash("cred")
	gw.Enabled = false
	if err := ws.db.SaveGateway(*gw); err != nil {
		t.Fatal(err)
	}
	if canReinstallGateway(gw) {
		t.Fatal("disabled gateway shows reinstall")
	}
	if _, err := ws.gatewayAction(gw, "reinstall", map[string]any{"new_token": true}, now); err == nil ||
		!strings.Contains(err.Error(), "غیرفعال") {
		t.Fatalf("reinstall on disabled gateway: %v", err)
	}
	if _, err := ws.gatewayAction(gw, "rotate-credential", nil, now); err == nil ||
		!strings.Contains(err.Error(), "غیرفعال") {
		t.Fatalf("rotate on disabled gateway: %v", err)
	}
}

// Items 7+8: expired pending is not delivered and accepts no
// report; succeeded needs running; duplicate running heartbeats
// refresh the deadline.
func TestRound17ReinstallExpiryAndTransitions(t *testing.T) {
	now := time.Now().Unix()
	g := &database.Gateway{Enabled: true, ReinstallID: "id1", ReinstallState: "pending",
		ReinstallRequestedAt: now - 3600, ReinstallExpiresAt: now - 60,
		ReinstallUpdatedAt: now - 3600}
	if reinstallDirective(g, now) != nil {
		t.Fatal("expired pending directive delivered")
	}
	if applyReinstallReport(g, &nodeReinstallReport{ID: "id1", State: "running"}, now) {
		t.Fatal("report accepted for expired pending request")
	}
	g.ReinstallExpiresAt = now + 600
	g.Enabled = false
	if reinstallDirective(g, now) != nil {
		t.Fatal("directive delivered to disabled gateway")
	}
	g.Enabled = true
	if applyReinstallReport(g, &nodeReinstallReport{ID: "id1", State: "succeeded"}, now) {
		t.Fatal("succeeded from pending accepted without running")
	}
	if g.ReinstallState != "pending" {
		t.Fatal("rejected succeeded mutated state")
	}
	if !applyReinstallReport(g, &nodeReinstallReport{ID: "id1", State: "running",
		Message: "در حال نصب"}, now) {
		t.Fatal("running from pending refused")
	}
	// Duplicate running report 2 minutes later refreshes deadline.
	if !applyReinstallReport(g, &nodeReinstallReport{ID: "id1", State: "running",
		Message: "در حال نصب"}, now+120) {
		t.Fatal("duplicate running heartbeat did not refresh")
	}
	if g.ReinstallUpdatedAt != now+120 {
		t.Fatalf("running deadline not refreshed: %d", g.ReinstallUpdatedAt)
	}
	if got := reinstallDerivedState(g, now+120+reinstallRunningDeadlineSeconds-60); got != "running" {
		t.Fatalf("live running node reads %q, want running", got)
	}
	if !applyReinstallReport(g, &nodeReinstallReport{ID: "id1", State: "succeeded"}, now+180) {
		t.Fatal("succeeded from running refused")
	}
}

// Item 10: a heartbeat report is not applied when the credential
// was revoked after the auth lookup.
func TestRound17HeartbeatReportAfterRevokeDropped(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	cred := "r17-cred"
	gw := &database.Gateway{ID: "r17gw", Name: "r17", Enabled: true,
		ApprovalStatus: database.GatewayApproved,
		CredentialHash: nodeSecretHash(cred), InstanceID: "inst-r17",
		CreatedAt: now, UpdatedAt: now}
	if err := ws.db.SaveGateway(*gw); err != nil {
		t.Fatal(err)
	}
	// Revoke lands before the report is recorded.
	revoked := *gw
	revoked.CredentialHash = ""
	revoked.ApprovalStatus = database.GatewayAwaitingJoin
	if err := ws.db.SaveGateway(revoked); err != nil {
		t.Fatal(err)
	}
	rep := &nodeReport{GatewayID: gw.ID, InstanceID: "inst-r17",
		State: "serving", Serving: true, Version: "v9"}
	err := ws.recordGatewayReportChecked(gw, rep, now, nodeSecretHash(cred), "final")
	if !errors.Is(err, errGatewayCredentialStale) {
		t.Fatalf("report after revoke: %v", err)
	}
	stored, _ := ws.db.GetGateway(gw.ID)
	if stored.LastHeartbeatAt != 0 || stored.Version == "v9" {
		t.Fatalf("revoked gateway absorbed heartbeat report: %+v", stored)
	}
	// The same report with a live credential lands.
	live := revoked
	live.CredentialHash = nodeSecretHash(cred)
	live.ApprovalStatus = database.GatewayApproved
	if err := ws.db.SaveGateway(live); err != nil {
		t.Fatal(err)
	}
	gw2 := live
	if err := ws.recordGatewayReportChecked(&gw2, rep, now, nodeSecretHash(cred), "final"); err != nil {
		t.Fatalf("live heartbeat refused: %v", err)
	}
	stored, _ = ws.db.GetGateway(gw.ID)
	if stored.LastHeartbeatAt != now {
		t.Fatal("live heartbeat not recorded")
	}
}

// Item 11: internal wallet kinds cannot be stamped by public
// callers (idempotency poisoning); internal flows still work.
func TestRound17ReservedWalletKinds(t *testing.T) {
	for _, kind := range []string{"panel_purchase", "panel_wallet", "usage", " Panel_Purchase "} {
		if err := validatePublicWalletKind(kind, "order-1"); err == nil {
			t.Errorf("reserved kind %q accepted from public caller", kind)
		}
	}
	for _, kind := range []string{"", "charge", "manual", "gift"} {
		if err := validatePublicWalletKind(kind, "order-1"); err != nil {
			t.Errorf("public kind %q refused: %v", kind, err)
		}
	}
	if err := validatePublicWalletKind("charge", strings.Repeat("x", 200)); err == nil {
		t.Error("oversized order_id accepted")
	}
}

// Item 12: save_payg amounts are capped in savePaygSettings
// itself, whichever surface saves.
func TestRound17SavePaygAmountCap(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	before := ws.loadPaygSettings()
	for _, mutate := range []func(*paygSettings){
		func(s *paygSettings) { s.FixedHourly = paygMaxAmountToman + 1 },
		func(s *paygSettings) { s.UserHourly = -1 },
		func(s *paygSettings) { s.MinCharge = paygMaxAmountToman + 1 },
		func(s *paygSettings) { s.PanelMinBalance = paygMaxAmountToman + 1 },
		func(s *paygSettings) { s.DisplayDNSPrice = paygMaxAmountToman + 1 },
	} {
		s := before
		mutate(&s)
		if err := ws.savePaygSettings(s); err == nil {
			t.Fatal("unbounded payg amount saved")
		}
	}
	if after := ws.loadPaygSettings(); after.FixedHourly != before.FixedHourly ||
		after.MinCharge != before.MinCharge {
		t.Fatal("refused payg save changed stored settings")
	}
}

// Item 13: TOTP enrollment rollback restores every field on a
// persist failure.
func TestRound17TOTPRollbackComplete(t *testing.T) {
	fail := func(*database.AuthSettings) error { return errors.New("disk") }
	a := &database.AuthSettings{TOTPPending: "old-pending"}
	if err := a.SetTOTPPending("new-pending", fail); err == nil {
		t.Fatal("persist failure swallowed")
	}
	if a.GetPendingSecret() != "old-pending" {
		t.Fatalf("pending not rolled back: %q", a.GetPendingSecret())
	}
	b := &database.AuthSettings{TOTPSecret: "prev-secret",
		TOTPPending: "pending-secret", TOTPConfirmedAt: "2026-01-01T00:00:00Z"}
	confirmed, err := b.ConfirmTOTP("123456", "2026-02-01T00:00:00Z",
		func(secret, code string) bool { return secret == "pending-secret" }, fail)
	if err == nil || confirmed {
		t.Fatalf("confirm persist failure: confirmed=%v err=%v", confirmed, err)
	}
	if b.GetPendingSecret() != "pending-secret" || b.TOTPEnabled ||
		b.GetTOTPSecret() != "prev-secret" || b.TOTPConfirmedAt != "2026-01-01T00:00:00Z" {
		t.Fatalf("confirm rollback incomplete: %+v", b.Snapshot())
	}
}

// Item 15: portal UUID carries title= and wraps instead of
// truncating on mobile.
func TestRound17PortalUUIDTitleAndWrap(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	client, err := ws.clients.CreateClient("r17-portal", 30, "10.0.0.9")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/sub/"+client.Token, nil)
	req.RemoteAddr = "198.51.100.61:12345"
	w := httptest.NewRecorder()
	ws.buildAdminHandler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("portal status %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `title="`+client.UUID+`"`) {
		t.Fatal("portal UUID has no title attribute")
	}
	css, err := os.ReadFile("../../web/css/portal.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), "overflow-wrap: anywhere") {
		t.Fatal("portal copy-row-val does not wrap")
	}
}
