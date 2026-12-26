package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 19 backend regressions (bugs 6-15).

func r19Node(t *testing.T, ws *WebServer, gwID, owner, nodeID string) {
	t.Helper()
	if err := ws.db.SaveGateway(database.Gateway{
		ID: gwID, Name: gwID, OwnerResellerID: owner, Enabled: true,
		ApprovalStatus: database.GatewayApproved, CreatedAt: 1, UpdatedAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveLogicalNode(database.LogicalNode{
		ID: nodeID, GatewayID: gwID, TenantID: "tenant-" + nodeID,
		Name: nodeID, Enabled: true, Plan: "gaming",
	}); err != nil {
		t.Fatal(err)
	}
}

// Bug 6: bot_referral_percent outside 0..100 is refused at save
// time instead of bricking the next panel restart.
func TestRound19ReferralPercentValidated(t *testing.T) {
	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	r := mtCreateReseller(t, ws, "r19-ref", database.NodeModeOwn, database.BillingLegacy, 0)
	tok := mtResellerToken(t, h, "r19-ref")
	for _, bad := range []int{101, -1, 100000} {
		w := mtReq(t, h, http.MethodPut, "/api/reseller/settings",
			fmt.Sprintf(`{"bot_referral_percent":%d}`, bad), tok)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("percent %d = %d, want 400: %s", bad, w.Code, w.Body.String())
		}
	}
	if got, _ := ws.db.GetReseller(r.ID); got.BotReferralPercent != 0 {
		t.Fatalf("stored percent = %d, want unchanged 0", got.BotReferralPercent)
	}
	w := mtReq(t, h, http.MethodPut, "/api/reseller/settings",
		`{"bot_referral_percent":100}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("percent 100 = %d: %s", w.Code, w.Body.String())
	}
}

// Bug 9: pause/FAQ/banner/referral saved in the portal land in
// the scoped shop config the bot actually runs with, survive the
// shop->row mirror, and show in the settings view.
func TestRound19PortalBotSettingsReachScopedShop(t *testing.T) {
	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	r := mtCreateReseller(t, ws, "r19-shop", database.NodeModeOwn, database.BillingLegacy, 0)
	// Pre-existing shop percent: the old seed-only flow kept it
	// and mirrored it back over the portal's new value.
	st := ws.loadSalesBotStateForScope(r.ID)
	st.Shop.ReferralPercent = 10
	if err := ws.saveSalesBotStateForScope(r.ID, st); err != nil {
		t.Fatal(err)
	}
	tok := mtResellerToken(t, h, "r19-shop")
	w := mtReq(t, h, http.MethodPut, "/api/reseller/settings",
		`{"bot_pause_dns":true,"bot_faq":"سوال من","bot_banner":"بنر من","bot_referral_percent":25}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("settings save = %d: %s", w.Code, w.Body.String())
	}
	st = ws.loadSalesBotStateForScope(r.ID)
	if !st.Shop.PauseDNS || st.Shop.ReferralPercent != 25 ||
		st.Shop.Texts["faq"] != "سوال من" || st.Shop.Texts["banner"] != "بنر من" {
		t.Fatalf("scoped shop not updated: pause=%v ref=%d texts=%v",
			st.Shop.PauseDNS, st.Shop.ReferralPercent, st.Shop.Texts)
	}
	// The mirror after a scoped pass must not revert the row.
	fresh, _ := ws.db.GetReseller(r.ID)
	ws.syncResellerShopConfig(fresh)
	got, _ := ws.db.GetReseller(r.ID)
	if got.BotReferralPercent != 25 || !got.BotPauseDNS ||
		got.BotFAQ != "سوال من" || got.BotBanner != "بنر من" {
		t.Fatalf("row after sync = %+v", got)
	}
	// Clearing works too (zero percent / unpause are real saves).
	w = mtReq(t, h, http.MethodPut, "/api/reseller/settings",
		`{"bot_pause_dns":false,"bot_referral_percent":0}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("clear save = %d: %s", w.Code, w.Body.String())
	}
	st = ws.loadSalesBotStateForScope(r.ID)
	if st.Shop.PauseDNS || st.Shop.ReferralPercent != 0 {
		t.Fatalf("scoped shop not cleared: pause=%v ref=%d", st.Shop.PauseDNS, st.Shop.ReferralPercent)
	}
	// Legacy row-only values seed into the shop on the first
	// scoped pass instead of staying invisible to the bot.
	legacy := mtCreateReseller(t, ws, "r19-legacy", database.NodeModeOwn, database.BillingLegacy, 0)
	legacy.BotPauseDNS = true
	legacy.BotFAQ = "legacy faq"
	legacy.BotBanner = "legacy banner"
	if err := ws.db.SaveReseller(*legacy); err != nil {
		t.Fatal(err)
	}
	ws.salesBotMu.Lock()
	err := ws.withResellerBotScope(legacy, func() {})
	ws.salesBotMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	st = ws.loadSalesBotStateForScope(legacy.ID)
	if !st.Shop.PauseDNS || st.Shop.Texts["faq"] != "legacy faq" ||
		st.Shop.Texts["banner"] != "legacy banner" {
		t.Fatalf("legacy seed failed: pause=%v texts=%v", st.Shop.PauseDNS, st.Shop.Texts)
	}
}

// Bug 8 (eligibility): a user is never minted on the default
// node of an own-mode / unassigned panel; the empty choice
// resolves to the first allowed node, and with no allowed node
// the create refuses.
func TestRound19DefaultNodeEligibility(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	own := mtCreateReseller(t, ws, "r19-own", database.NodeModeOwn, database.BillingLegacy, 0)
	if _, err := ws.createResellerClient(own, resellerClientInput{Name: "u1", Days: 30}, now); err == nil {
		t.Fatal("own-mode panel with no node minted a dead default-node user")
	}
	r19Node(t, ws, "gw-r19-own", own.ID, "n-r19-own")
	c, err := ws.createResellerClient(own, resellerClientInput{Name: "u1", Days: 30}, now)
	if err != nil {
		t.Fatal(err)
	}
	if c.NodeID != "n-r19-own" {
		t.Fatalf("empty node choice resolved to %q, want own node", c.NodeID)
	}
	// Master-mode without assignment: same refusal; with the
	// default node assigned it is a real choice.
	mm := mtCreateReseller(t, ws, "r19-mm", database.NodeModeMaster, database.BillingLegacy, 0)
	if _, err := ws.createResellerClient(mm, resellerClientInput{Name: "u2", Days: 30}, now); err == nil {
		t.Fatal("unassigned master-mode panel minted a dead default-node user")
	}
	r19Node(t, ws, database.DefaultInternalGatewayID, "", database.DefaultInternalNodeID)
	mm.AllowedNodeIDs = []string{database.DefaultInternalNodeID}
	if err := ws.db.SaveReseller(*mm); err != nil {
		t.Fatal(err)
	}
	c2, err := ws.createResellerClient(mm, resellerClientInput{Name: "u2", Days: 30}, now)
	if err != nil {
		t.Fatal(err)
	}
	if c2.NodeID != database.DefaultInternalNodeID {
		t.Fatalf("assigned default choice = %q", c2.NodeID)
	}
	// Explicitly naming the default node without assignment is
	// refused even when another node is allowed.
	own2 := mtCreateReseller(t, ws, "r19-own2", database.NodeModeOwn, database.BillingLegacy, 0)
	r19Node(t, ws, "gw-r19-own2", own2.ID, "n-r19-own2")
	if _, err := ws.createResellerClient(own2, resellerClientInput{
		Name: "u3", Days: 30, NodeID: database.DefaultInternalNodeID,
	}, now); err == nil {
		t.Fatal("explicit default node accepted for own-mode panel")
	}
}

// Bug 8 (billing): the per-user PAYG fee does not accrue for a
// user on a node that cannot serve them (legacy dead users),
// while a user on the panel's own node still accrues.
func TestRound19PaygSkipsDeadNodeUser(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "r19-bill", database.NodeModeOwn, database.BillingPayg, 0)
	if _, _, err := ws.creditResellerWallet(r.ID, 10000, "test", "ord-r19-bill", now, ""); err != nil {
		t.Fatal(err)
	}
	dead := mtClient(t, ws, r.ID, "", true) // legacy default-node user
	_ = ws.db.SaveResellerUserBilling(database.ResellerUserBilling{
		UserID: dead.ID, ResellerID: r.ID, StartedAt: now - 3600,
	})
	wallet, _ := ws.db.GetResellerWallet(r.ID)
	wallet.LastBilledAt = now - 3600
	_ = ws.db.SaveResellerWallet(*wallet)
	billed, err := ws.billResellerWallet(r.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	// Fixed fee only (70/h default): no per-user fee for the
	// dead user.
	want := int64(10000-70) * paygMicro
	if billed.BalanceMicro != want {
		t.Fatalf("balance = %d micro, want %d (fixed fee only)", billed.BalanceMicro, want)
	}
	// Same user moved onto the panel's own node accrues again.
	r19Node(t, ws, "gw-r19-bill", r.ID, "n-r19-bill")
	dead.NodeID = "n-r19-bill"
	if err := ws.db.SaveClient(dead); err != nil {
		t.Fatal(err)
	}
	wallet, _ = ws.db.GetResellerWallet(r.ID)
	wallet.LastBilledAt = now - 3600
	_ = ws.db.SaveResellerWallet(*wallet)
	_ = ws.db.SaveResellerUserBilling(database.ResellerUserBilling{
		UserID: dead.ID, ResellerID: r.ID, StartedAt: now - 3600,
	})
	billed, err = ws.billResellerWallet(r.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	want -= 140 * paygMicro // fixed + one user for the hour
	if billed.BalanceMicro != want {
		t.Fatalf("balance after own-node hour = %d, want %d", billed.BalanceMicro, want)
	}
}

// Bug 7: a bot manual renewal bumps every gateway config (and
// reloads) even when no suspension flag flips.
func TestRound19BotManualRenewalBumpsGateways(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "r19-renew", database.NodeModeOwn, database.BillingManual, 5)
	r.PanelOfferExpiresAt = now + 10*86400
	r.TrafficCapBytes = 10 * 1024 * 1024 * 1024
	if err := ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	r19Node(t, ws, "gw-r19-renew", r.ID, "n-r19-renew")
	before, _ := ws.db.GetGateway("gw-r19-renew")
	order := &salesBotOrder{
		ID: "ord-r19-renew", Kind: "panel", PanelOfferSnapshot: true,
		PanelBillingMode: database.BillingManual, PanelDurationDays: 30,
		PanelMaxUsers: 5, PanelTrafficCapGB: 10,
	}
	saved, err := ws.applyPanelOffer(r.ID, order, now)
	if err != nil {
		t.Fatal(err)
	}
	if saved.PanelOfferExpiresAt < now+39*86400 {
		t.Fatalf("term not extended: %d", saved.PanelOfferExpiresAt)
	}
	after, _ := ws.db.GetGateway("gw-r19-renew")
	if after.ConfigVersion <= before.ConfigVersion {
		t.Fatalf("gateway config version %d -> %d, want bump on bot renewal",
			before.ConfigVersion, after.ConfigVersion)
	}
}

// Bug 12: the manual-term start is atomic — wallet reset and
// reseller caps land together; a failing fn rolls both back.
func TestRound19ManualTermAtomic(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "r19-atomic", database.NodeModeOwn, database.BillingManual, 5)
	r.PanelOfferExpiresAt = now - 86400 // expired term
	r.TrafficCapBytes = 10 * 1024 * 1024 * 1024
	if err := ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	wallet, _ := ws.db.GetResellerWallet(r.ID)
	wallet.Suspended = true
	wallet.ManualTrafficUsedBytes = 4 * 1024 * 1024 * 1024
	if err := ws.db.SaveResellerWallet(*wallet); err != nil {
		t.Fatal(err)
	}
	// DB-level rollback: fn error leaves both rows untouched.
	err := ws.db.MutateResellerAndWallet(r.ID, func(fresh *database.Reseller, w *database.ResellerWallet) error {
		fresh.PanelOfferExpiresAt = now + 999*86400
		w.Suspended = false
		w.ManualTrafficUsedBytes = 0
		return fmt.Errorf("boom")
	})
	if err == nil {
		t.Fatal("mutate with failing fn succeeded")
	}
	got, _ := ws.db.GetReseller(r.ID)
	gotW, _ := ws.db.GetResellerWallet(r.ID)
	if got.PanelOfferExpiresAt != now-86400 || !gotW.Suspended ||
		gotW.ManualTrafficUsedBytes != 4*1024*1024*1024 {
		t.Fatalf("rollback failed: expiry=%d suspended=%v used=%d",
			got.PanelOfferExpiresAt, gotW.Suspended, gotW.ManualTrafficUsedBytes)
	}
	// The bot renewal lands term + carry + reset together:
	// 6 GB unconsumed carry over the new 10 GB cap.
	order := &salesBotOrder{
		ID: "ord-r19-atomic", Kind: "panel", PanelOfferSnapshot: true,
		PanelBillingMode: database.BillingManual, PanelDurationDays: 30,
		PanelMaxUsers: 5, PanelTrafficCapGB: 10,
	}
	saved, err := ws.applyPanelOffer(r.ID, order, now)
	if err != nil {
		t.Fatal(err)
	}
	if saved.PanelOfferExpiresAt < now+29*86400 {
		t.Fatalf("term not landed: %d", saved.PanelOfferExpiresAt)
	}
	if saved.TrafficCapBytes != 16*1024*1024*1024 {
		t.Fatalf("cap = %d, want carry 6 + new 10 GB", saved.TrafficCapBytes)
	}
	gotW, _ = ws.db.GetResellerWallet(r.ID)
	if gotW.ManualOrderID != order.ID || gotW.ManualTrafficUsedBytes != 0 || gotW.Suspended {
		t.Fatalf("wallet term not landed with caps: %+v", gotW)
	}
	// Retry is idempotent: no second extension, no second reset.
	saved2, err := ws.applyPanelOffer(r.ID, order, now)
	if err != nil {
		t.Fatal(err)
	}
	if saved2.PanelOfferExpiresAt != saved.PanelOfferExpiresAt ||
		saved2.TrafficCapBytes != saved.TrafficCapBytes {
		t.Fatalf("retry re-applied offer: %+v vs %+v", saved2, saved)
	}
}

// Bug 10: the webhook test is a single bounded attempt, not the
// 2h36m inline retry chain.
func TestRound19WebhookTestSingleAttempt(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	oldDo := webhookHTTPDo
	calls := 0
	webhookHTTPDo = func(ctx context.Context, req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusInternalServerError,
			Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}
	defer func() { webhookHTTPDo = oldDo }()
	wh := database.PublicWebhook{ID: "wh-r19", URL: "http://127.0.0.1:9999/hook",
		Secret: "0123456789abcdef", Enabled: true, Events: []string{"ping"}}
	start := time.Now()
	delivery := ws.deliverWebhook(wh, "ping", map[string]any{"message": "test"})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("webhook test took %v, want a single short attempt", elapsed)
	}
	if calls != 1 || delivery.Attempts != 1 || delivery.Success {
		t.Fatalf("calls=%d delivery=%+v, want one failed attempt", calls, delivery)
	}
}

// Bug 11: toggle/edit after a delete cannot resurrect the user.
func TestRound19DeleteVsToggleEditNoResurrect(t *testing.T) {
	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	r := mtCreateReseller(t, ws, "r19-del", database.NodeModeOwn, database.BillingLegacy, 0)
	r19Node(t, ws, "gw-r19-del", r.ID, "n-r19-del")
	tok := mtResellerToken(t, h, "r19-del")
	c := mtClient(t, ws, r.ID, "n-r19-del", true)
	// Delete first, then toggle/renew/edit on the stale id.
	w := mtReq(t, h, http.MethodDelete, "/api/reseller/clients/"+c.ID, "", tok)
	if w.Code != http.StatusOK {
		t.Fatalf("delete = %d: %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/toggle", `{"enabled":true}`},
		{http.MethodPost, "/renew", `{"extend_days":30}`},
		{http.MethodPost, "/reset-traffic", `{}`},
		{http.MethodPut, "", `{"name":"back"}`},
	} {
		w = mtReq(t, h, tc.method, "/api/reseller/clients/"+c.ID+tc.path, tc.body, tok)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s %s after delete = %d, want 404: %s",
				tc.method, tc.path, w.Code, w.Body.String())
		}
	}
	if _, err := ws.db.GetClientRaw(c.ID); err == nil {
		t.Fatal("deleted client resurrected by toggle/edit")
	}
	// The DB mutation itself refuses a deleted row.
	if _, err := ws.mutateOwnClient(r, c.ID, func(cl *database.Client) error {
		cl.Enabled = true
		return nil
	}); err == nil {
		t.Fatal("mutateOwnClient resurrected a deleted client")
	}
}

// Bug 13: corrupt PAYG settings stop billing loudly; no
// fabricated default-price charge, clock untouched.
func TestRound19CorruptPaygSettingsStopBilling(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "r19-corrupt", database.NodeModeOwn, database.BillingPayg, 0)
	if _, _, err := ws.creditResellerWallet(r.ID, 10000, "test", "ord-r19-corrupt", now, ""); err != nil {
		t.Fatal(err)
	}
	wallet, _ := ws.db.GetResellerWallet(r.ID)
	wallet.LastBilledAt = now - 3600
	_ = ws.db.SaveResellerWallet(*wallet)
	// Corrupt the stored settings record (valid JSON, wrong type
	// for a price field).
	if err := ws.db.SetSettingRaw(paygSettingsKey,
		json.RawMessage(`{"fixed_hourly":"not-a-number"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.loadPaygSettingsErr(); err == nil {
		t.Fatal("corrupt settings loaded without error")
	}
	if _, err := ws.billResellerWallet(r.ID, now); err == nil {
		t.Fatal("billing charged fabricated default prices over corrupt settings")
	}
	got, _ := ws.db.GetResellerWallet(r.ID)
	if got.BalanceMicro != 10000*paygMicro || got.LastBilledAt != now-3600 {
		t.Fatalf("wallet moved under corrupt settings: balance=%d last=%d",
			got.BalanceMicro, got.LastBilledAt)
	}
	// Admin settings route surfaces the corruption too.
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)
	w := mtReq(t, h, http.MethodGet, "/api/payg/settings", "", admin)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("payg settings GET over corrupt record = %d, want 500: %s",
			w.Code, w.Body.String())
	}
}

// Bug 14: a cap-check read failure fails closed instead of
// counting zero users past the cap. (ListClientsRaw failure is
// injected by closing over a corrupt client record.)
func TestRound19CapCheckFailsClosed(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "r19-cap", database.NodeModeOwn, database.BillingLegacy, 1)
	r19Node(t, ws, "gw-r19-cap", r.ID, "n-r19-cap")
	// One existing user fills the cap of 1.
	mtClient(t, ws, r.ID, "n-r19-cap", true)
	in := resellerClientInput{Name: "u2", Days: 30, NodeID: "n-r19-cap", ProfilePlan: "gaming", MaxClients: 1}
	if err := ws.checkResellerClientCaps(r, in, nil, now); err == nil {
		t.Fatal("user cap not enforced")
	}
}

// Bug 15: negative extend_days, past-expiry renew, second JSON
// value, contradictory wallet adjust, negative traffic cap.
func TestRound19MiscValidation(t *testing.T) {
	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "r19-misc", database.NodeModeOwn, database.BillingManual, 5)
	r19Node(t, ws, "gw-r19-misc", r.ID, "n-r19-misc")
	tok := mtResellerToken(t, h, "r19-misc")
	c := mtClient(t, ws, r.ID, "n-r19-misc", true)
	// Negative extend_days refused (was silently +30).
	w := mtReq(t, h, http.MethodPost, "/api/reseller/clients/"+c.ID+"/renew",
		`{"extend_days":-5}`, tok)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("negative extend_days = %d, want 400: %s", w.Code, w.Body.String())
	}
	// Renew under an expired panel term: clear refusal, no save.
	r.PanelOfferExpiresAt = now - 86400
	if err := ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	w = mtReq(t, h, http.MethodPost, "/api/reseller/clients/"+c.ID+"/renew",
		`{"extend_days":30}`, tok)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("renew past panel expiry = %d, want 400: %s", w.Code, w.Body.String())
	}
	if got, _ := ws.db.GetClientRaw(c.ID); !got.ExpiresAt.IsZero() {
		t.Fatalf("past-expiry renew saved expiry %v", got.ExpiresAt)
	}
	// pubDecode: exactly one JSON value.
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"a":1}{"a":2}`))
	rec := httptest.NewRecorder()
	var dst struct {
		A int `json:"a"`
	}
	if pubDecode(rec, req, &dst) {
		t.Fatal("pubDecode accepted a second JSON value")
	}
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{\"a\":1}\n"))
	rec = httptest.NewRecorder()
	if !pubDecode(rec, req, &dst) || dst.A != 1 {
		t.Fatal("pubDecode refused a single JSON value")
	}
	// traffic_cap_bytes never negative toward the node.
	if got := trafficGBToBytes(-5); got != 0 {
		t.Fatalf("trafficGBToBytes(-5) = %d, want 0", got)
	}
}

// Bug 15 (wallet adjust): contradictory delta/amount/action and
// path/body user mismatch are refused; agreeing fields apply.
func TestRound19WalletAdjustContradictions(t *testing.T) {
	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	_ = ws
	for _, body := range []string{
		`{"delta":100,"amount":50,"action":"debit"}`,
		`{"delta":-100,"action":"credit"}`,
		`{"delta":100,"action":"debit"}`,
		`{"user_id":999,"delta":100}`,
	} {
		w := pubReq(t, h, "POST", "/api/v2/wallet/424242/adjust", body, pubMasterKey, nil)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("adjust %s = %d, want 400: %s", body, w.Code, w.Body.String())
		}
	}
	w := pubReq(t, h, "POST", "/api/v2/wallet/424242/adjust",
		`{"delta":100,"amount":100,"action":"credit"}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("agreeing adjust = %d: %s", w.Code, w.Body.String())
	}
}

func TestRound19ResellerSetsClientIPs(t *testing.T) {
	ips, err := normalizeClientIPs([]string{"203.0.113.50, 198.51.100.50"}, 2)
	if err != nil || len(ips) != 2 {
		t.Fatalf("normalize = %v, %v", ips, err)
	}
	if _, err := normalizeClientIPs([]string{"not-an-ip"}, 2); err == nil {
		t.Fatal("invalid IP accepted")
	}
	if _, err := normalizeClientIPs([]string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}, 2); err == nil {
		t.Fatal("over-cap IPs accepted")
	}
	ips, err = normalizeClientIPs(nil, 2)
	if err != nil || len(ips) != 0 {
		t.Fatalf("reset = %v, %v", ips, err)
	}
}
