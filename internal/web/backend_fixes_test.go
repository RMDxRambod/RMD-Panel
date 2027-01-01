package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Regression tests for the backend audit fixes: reseller present-map
// edits, save errors never reporting false success, route-aware body
// limits, theme deletion, orphan compensation, nil guards and exact
// subpath arity (404 before any mutation).

func TestPanelResellerEditPresentMap(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)

	expires := time.Now().Unix() + 30*86400
	create := fmt.Sprintf(`{"username":"res1","password":%q,"name":"R1","neon_color":"#ff0000",`+
		`"expires_at":%d,"traffic_cap_gb":10,"sub_locked":true,"sub_theme_id":"terminal","billing_mode":"legacy"}`,
		testAdminPassword, expires)
	w := mtReq(t, h, http.MethodPost, "/api/resellers", create, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("create reseller: %d %s", w.Code, w.Body.String())
	}
	stored, err := ws.db.GetResellerByUsername("res1")
	if err != nil {
		t.Fatal(err)
	}
	if !stored.SubLocked {
		t.Fatal("createReseller dropped sub_locked")
	}
	if stored.SubThemeID != "terminal" || stored.NeonColor != "#ff0000" ||
		stored.ExpiresAt != expires || stored.TrafficCapBytes != 10*1024*1024*1024 {
		t.Fatalf("created reseller fields wrong: %+v", stored)
	}

	// Unknown theme on create is rejected before anything is saved.
	w = mtReq(t, h, http.MethodPost, "/api/resellers",
		fmt.Sprintf(`{"username":"res2","password":%q,"sub_theme_id":"no-such-theme"}`, testAdminPassword), admin)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("create with unknown theme = %d, want 400: %s", w.Code, w.Body.String())
	}
	if _, err := ws.db.GetResellerByUsername("res2"); err == nil {
		t.Fatal("reseller with unknown theme was saved")
	}

	// Omission never clears: a partial panel PUT keeps neon/expiry/cap.
	w = mtReq(t, h, http.MethodPut, "/api/resellers/"+stored.ID, `{"name":"renamed"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("partial PUT: %d %s", w.Code, w.Body.String())
	}
	after, err := ws.db.GetReseller(stored.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Name != "renamed" || after.NeonColor != "#ff0000" ||
		after.ExpiresAt != expires || after.TrafficCapBytes != 10*1024*1024*1024 {
		t.Fatalf("omission cleared fields: %+v", after)
	}

	// Explicit zero/empty clears.
	w = mtReq(t, h, http.MethodPut, "/api/resellers/"+stored.ID,
		`{"neon_color":"","expires_at":0,"traffic_cap_gb":0}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("explicit-clear PUT: %d %s", w.Code, w.Body.String())
	}
	after, err = ws.db.GetReseller(stored.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.NeonColor != "" || after.ExpiresAt != 0 || after.TrafficCapBytes != 0 {
		t.Fatalf("explicit zero/empty did not clear: %+v", after)
	}
	if after.Name != "renamed" {
		t.Fatalf("unrelated field changed: %+v", after)
	}
}

func TestCreateResellerTrialDefaults(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r, err := ws.createReseller(resellerInput{
		Username: "trial1", Password: testAdminPassword,
		BillingMode: database.BillingTrial, TrialDays: 3,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if r.MaxUsers != 5 || r.ExpiresAt != now+3*86400 {
		t.Fatalf("trial caps not applied before save: %+v", r)
	}
	wallet, err := ws.db.GetResellerWallet(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if wallet.BillingMode != database.BillingTrial || wallet.TrialEndsAt != now+3*86400 || wallet.Suspended {
		t.Fatalf("trial wallet wrong: %+v", wallet)
	}
}

func TestSaveErrorsAreNotFalseSuccess(t *testing.T) {
	// Nil-DB guards: no fake success, no one-time secret.
	var nilDB *database.DB
	if err := nilDB.MutatePublicAPIState(func(st *database.PublicAPIState) error { return nil }); err == nil {
		t.Fatal("MutatePublicAPIState on nil DB returned nil error")
	}
	if err := (&WebServer{}).saveThemes(themesState{}); err == nil {
		t.Fatal("saveThemes on nil DB returned nil error")
	}

	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.SetSubscriptionSettings(&database.SubscriptionSettings{})
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)
	now := time.Now().Unix()

	gw := database.Gateway{ID: "gw1", Name: "gw1", Enabled: true, ConfigVersion: 1,
		ApprovalStatus: database.GatewayApproved, CredentialHash: "x"}
	if err := db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	reseller := mtCreateReseller(t, ws, "victim", database.NodeModeMaster, database.BillingLegacy, 0)
	if err := db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		st.Keys = append(st.Keys, database.PublicAPIKey{ID: "k1", Name: "k", Hash: "h", Scopes: []string{"read"}})
		st.Webhooks = append(st.Webhooks, database.PublicWebhook{
			ID: "w1", URL: "https://example.com/hook", Events: []string{"ping"},
			Secret: "0123456789abcdef0123", Enabled: true,
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Fault injection: every save below now fails.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := ws.gatewayAction(&gw, "disable", map[string]any{}, now); err == nil {
		t.Fatal("gatewayAction disable on closed DB reported success")
	}
	if _, err := ws.gatewayAction(&gw, "cache-flush", map[string]any{}, now); err == nil {
		t.Fatal("gatewayAction cache-flush on closed DB reported success")
	}
	if _, err := ws.gatewayAction(&gw, "revoke-join-code", map[string]any{}, now); err == nil {
		t.Fatal("gatewayAction revoke-join-code on closed DB reported success")
	}
	if err := ws.deleteGatewayCascade(&gw, now); err == nil {
		t.Fatal("deleteGatewayCascade on closed DB reported success")
	}
	if err := ws.deleteResellerCascade(reseller, now); err == nil {
		t.Fatal("deleteResellerCascade on closed DB reported success")
	}
	if err := ws.saveThemes(themesState{ActiveID: "terminal"}); err == nil {
		t.Fatal("saveThemes on closed DB reported success")
	}
	pending := database.Gateway{ID: "gw2", Name: "gw2"}
	if err := ws.ensureDefaultLogicalNode(&pending, now); err == nil {
		t.Fatal("ensureDefaultLogicalNode on closed DB reported success")
	}
	if pending.DefaultNodeDone {
		t.Fatal("DefaultNodeDone set despite failed node save")
	}
	if _, raw, err := ws.createGateway(gatewayInput{Name: "orphan"}, "", now); err == nil || raw != "" {
		t.Fatalf("createGateway on closed DB = raw %q err %v, want error and no code", raw, err)
	}
	if raw, err := ws.issueJoinCode("gw1", now); err == nil || raw != "" {
		t.Fatalf("issueJoinCode on closed DB = raw %q err %v, want error and no code", raw, err)
	}

	// API keys: save failure is 500 (not 404, not revoked:true) and
	// the one-time secret is never shown.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/api-keys/k1/revoke", `{}`},
		{http.MethodDelete, "/api/v1/api-keys/k1", ""},
		{http.MethodPost, "/api/v1/api-keys/k1/rotate", `{}`},
		{http.MethodPatch, "/api/v1/api-keys/k1", `{"name":"new"}`},
		{http.MethodPost, "/api/v1/webhooks/w1/rotate-secret", `{}`},
		{http.MethodPatch, "/api/v1/webhooks/w1", `{"name":"new"}`},
		{http.MethodDelete, "/api/v1/webhooks/w1", ""},
	} {
		w := pubReq(t, h, tc.method, tc.path, tc.body, pubMasterKey, nil)
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("%s %s on closed DB = %d, want 500: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "rmd_live_") || strings.Contains(w.Body.String(), `"secret":"`) ||
			strings.Contains(w.Body.String(), `"revoked":true`) || strings.Contains(w.Body.String(), `"deleted":true`) {
			t.Fatalf("%s %s leaked a secret or false success: %s", tc.method, tc.path, w.Body.String())
		}
	}

	// Themes: import/activate on a closed DB are 500, not ok:true.
	for _, body := range []string{
		`{"action":"import","name":"t","content":".x{color:red}"}`,
		`{"action":"activate","id":"terminal"}`,
	} {
		w := mtReq(t, h, http.MethodPost, "/api/settings/themes", body, admin)
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("themes %s on closed DB = %d, want 500: %s", body, w.Code, w.Body.String())
		}
	}
}

func TestThemeDeleteActiveAssignmentsAndUnknown(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	sub := &database.SubscriptionSettings{}
	ws.SetSubscriptionSettings(sub)
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)

	w := mtReq(t, h, http.MethodPost, "/api/settings/themes",
		`{"action":"import","name":"mine","content":".x{color:red}"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("import theme: %d %s", w.Code, w.Body.String())
	}
	var imported struct {
		Theme importedTheme `json:"theme"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &imported); err != nil || imported.Theme.ID == "" {
		t.Fatalf("import response: %v %s", err, w.Body.String())
	}
	id := imported.Theme.ID

	w = mtReq(t, h, http.MethodPost, "/api/settings/themes",
		fmt.Sprintf(`{"action":"activate","id":%q}`, id), admin)
	if w.Code != http.StatusOK {
		t.Fatalf("activate theme: %d %s", w.Code, w.Body.String())
	}
	if sub.Snapshot().ThemeCSS == "" {
		t.Fatal("portal CSS not applied on activate")
	}
	reseller := mtCreateReseller(t, ws, "themed", database.NodeModeMaster, database.BillingLegacy, 0)
	reseller.SubThemeID = id
	if err := ws.db.SaveReseller(*reseller); err != nil {
		t.Fatal(err)
	}

	for _, badID := range []string{"no-such-theme", "terminal"} {
		w = mtReq(t, h, http.MethodPost, "/api/settings/themes",
			fmt.Sprintf(`{"action":"delete","id":%q}`, badID), admin)
		if w.Code != http.StatusNotFound {
			t.Fatalf("delete theme %q = %d, want 404: %s", badID, w.Code, w.Body.String())
		}
	}

	w = mtReq(t, h, http.MethodPost, "/api/settings/themes",
		fmt.Sprintf(`{"action":"delete","id":%q}`, id), admin)
	if w.Code != http.StatusOK {
		t.Fatalf("delete active theme: %d %s", w.Code, w.Body.String())
	}
	if got := ws.loadThemes().ActiveID; got != "" {
		t.Fatalf("active_id = %q after deleting active theme", got)
	}
	if css := sub.Snapshot().ThemeCSS; css != "" {
		t.Fatalf("portal CSS not cleared after deleting active theme: %q", css)
	}
	after, err := ws.db.GetReseller(reseller.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.SubThemeID != "" {
		t.Fatalf("reseller assignment not cleared: %q", after.SubThemeID)
	}
}

func TestBodyLimitRouteExemptions(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)
	img := strings.Repeat("a", 900_000)

	// save_shop with 3 images + a banner (~3.6 MiB) must pass the
	// middleware: the old outer 1 MiB cap killed it.
	body, _ := json.Marshal(map[string]any{
		"action": "save_shop",
		"data": map[string]any{
			"logo_data": img, "panel_logo_data": img, "banner_data": img,
			"section_banners": map[string]string{"start": img},
		},
	})
	if len(body) <= maxRequestBody {
		t.Fatalf("test body %d must exceed the 1 MiB default", len(body))
	}
	w := mtReq(t, h, http.MethodPost, "/api/sales-panel", string(body), admin)
	if w.Code != http.StatusOK {
		t.Fatalf("save_shop with images = %d: %.200s", w.Code, w.Body.String())
	}

	// Bot backup_restore with images likewise.
	body, _ = json.Marshal(map[string]any{
		"action": "backup_restore",
		"data": map[string]any{
			// Round 75: backup_restore is reauth-gated.
			"current_password": testAdminPassword,
			"format":           "RMD-SALES-BACKUP-1", "confirm": true,
			"shop": map[string]any{
				"logo_data": img, "banner_data": img,
				"section_banners": map[string]string{"start": img},
			},
		},
	})
	w = mtReq(t, h, http.MethodPost, "/api/sales-panel", string(body), admin)
	if w.Code != http.StatusOK {
		t.Fatalf("backup_restore with images = %d: %.200s", w.Code, w.Body.String())
	}

	// Theme import: 1.5 MiB of HTML padding around a small <style>
	// fits the aligned 2 MiB themes cap (dead under the old 1 MiB).
	content := "<html><!--" + strings.Repeat("x", 3<<19) + "--><style>.x{color:red}</style></html>"
	body, _ = json.Marshal(map[string]any{"action": "import", "name": "big", "content": content})
	w = mtReq(t, h, http.MethodPost, "/api/settings/themes", string(body), admin)
	if w.Code != http.StatusOK {
		t.Fatalf("theme import 1.5 MiB = %d: %.200s", w.Code, w.Body.String())
	}

	// Normal routes stay at 1 MiB.
	w = mtReq(t, h, http.MethodPost, "/api/resellers",
		padded(`"username":"big1"`, overCap), admin)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized normal route = %d, want 400", w.Code)
	}
	// The exemption is exact-suffix only.
	w = mtReq(t, h, http.MethodPost, "/api/sales-panel/extra", string(body), admin)
	if w.Code == http.StatusOK {
		t.Fatal("/api/sales-panel/extra must not be treated as the sales panel")
	}
	// And the sales cap itself still bounds: >16 MiB is refused.
	huge, _ := json.Marshal(map[string]any{
		"action": "save_shop",
		"data":   map[string]any{"_pad": strings.Repeat("9", maxSalesPanelBody+1)},
	})
	w = mtReq(t, h, http.MethodPost, "/api/sales-panel", string(huge), admin)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("sales-panel over 16 MiB = %d, want 400", w.Code)
	}
	// Banner count cap.
	banners := map[string]string{}
	for i := 0; i < 33; i++ {
		banners[fmt.Sprintf("s%d", i)] = "x"
	}
	body, _ = json.Marshal(map[string]any{
		"action": "save_shop", "data": map[string]any{"section_banners": banners},
	})
	w = mtReq(t, h, http.MethodPost, "/api/sales-panel", string(body), admin)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("33 section banners = %d, want 400: %.200s", w.Code, w.Body.String())
	}
}

func TestInvalidSubpaths404BeforeMutation(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)
	now := time.Now().Unix()

	if err := db.SaveGateway(database.Gateway{ID: "gw1", Name: "gw1", Enabled: true, ConfigVersion: 1}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveLogicalNode(database.LogicalNode{ID: "n1", GatewayID: "gw1", TenantID: "t1", Name: "n1", Enabled: true, Plan: "gaming"}); err != nil {
		t.Fatal(err)
	}
	reseller := mtCreateReseller(t, ws, "owner1", database.NodeModeOwn, database.BillingLegacy, 0)
	r19Node(t, ws, "gw-owner1", reseller.ID, "n-owner1")
	client, err := ws.createResellerClient(reseller, resellerClientInput{Name: "u1", Days: 30}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		st.Keys = append(st.Keys, database.PublicAPIKey{ID: "k1", Name: "k", Hash: "h", Scopes: []string{"read"}})
		st.Webhooks = append(st.Webhooks, database.PublicWebhook{
			ID: "w1", URL: "https://example.com/hook", Events: []string{"ping"},
			Secret: "original-secret-012345", Enabled: true,
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	resellerTok := mtResellerToken(t, h, "owner1")

	panelCases := []struct{ method, path, body, tok string }{
		{http.MethodDelete, "/api/nodes/gateways/gw1/garbage", "", admin},
		{http.MethodDelete, "/api/nodes/logical/n1/extra", "", admin},
		{http.MethodPost, "/api/resellers/" + reseller.ID + "/wallet/extra", `{"action":"credit","amount":100}`, admin},
		{http.MethodPost, "/api/resellers/" + reseller.ID + "/clients/extra", `{"name":"evil","days":30}`, admin},
		{http.MethodPost, "/api/reseller/clients/" + client.ID + "/toggle/extra", `{"enabled":false}`, resellerTok},
		{http.MethodDelete, "/api/reseller/nodes/gateways/gw1/garbage", "", resellerTok},
		{http.MethodDelete, "/api/reseller/nodes/logical/n1/extra", "", resellerTok},
	}
	for _, tc := range panelCases {
		w := mtReq(t, h, tc.method, tc.path, tc.body, tc.tok)
		if w.Code != http.StatusNotFound {
			t.Fatalf("panel %s %s = %d, want 404: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	pubCases := []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/nodes/n1/extra", ""},
		{http.MethodGet, "/api/v1/orders/o1/extra", ""},
		{http.MethodGet, "/api/v1/plans/p1/extra", ""},
		{http.MethodPost, "/api/v1/tickets/t1/reply/extra", `{"text":"hi"}`},
		{http.MethodGet, "/api/v1/tickets/t1/garbage", ""},
		{http.MethodPost, "/api/v1/api-keys/k1/revoke/extra", `{}`},
		{http.MethodDelete, "/api/v1/api-keys/k1/garbage", ""},
		{http.MethodPost, "/api/v1/webhooks/w1/rotate-secret/extra", `{}`},
		{http.MethodDelete, "/api/v1/webhooks/w1/garbage", ""},
		{http.MethodGet, "/api/v1/webhooks/deliveries/extra", ""},
		{http.MethodPost, "/api/v1/wallet/123/adjust/extra", `{"delta":100}`},
		{http.MethodGet, "/api/v1/wallet/123/garbage", ""},
		{http.MethodPost, "/api/v1/resellers/" + reseller.ID + "/wallet/extra", `{"amount":100}`},
	}
	for _, tc := range pubCases {
		w := pubReq(t, h, tc.method, tc.path, tc.body, pubMasterKey, nil)
		if w.Code != http.StatusNotFound {
			t.Fatalf("public %s %s = %d, want 404: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// Nothing mutated.
	if _, err := db.GetGateway("gw1"); err != nil {
		t.Fatal("gateway deleted via garbage subpath")
	}
	if _, err := db.GetLogicalNode("n1"); err != nil {
		t.Fatal("logical node deleted via garbage subpath")
	}
	if wallet, err := db.GetResellerWallet(reseller.ID); err != nil || wallet.BalanceMicro != 0 {
		t.Fatalf("reseller wallet mutated via garbage subpath: %+v %v", wallet, err)
	}
	clients, _ := db.ListClientsRaw()
	if len(clients) != 1 {
		t.Fatalf("client created via garbage subpath: %d clients", len(clients))
	}
	if stored, err := db.GetClientRaw(client.ID); err != nil || !stored.Enabled {
		t.Fatalf("client toggled via garbage subpath: %+v %v", stored, err)
	}
	st := db.LoadPublicAPIState()
	if len(st.Keys) != 1 || st.Keys[0].RevokedAt != 0 {
		t.Fatalf("api key revoked via garbage subpath: %+v", st.Keys)
	}
	if len(st.Webhooks) != 1 || st.Webhooks[0].Secret != "original-secret-012345" {
		t.Fatalf("webhook mutated via garbage subpath: %+v", st.Webhooks)
	}
	w := pubReq(t, h, http.MethodGet, "/api/v1/wallet/123", "", pubMasterKey, nil)
	if data := pubData(t, w); data["balance_toman"] != float64(0) {
		t.Fatalf("bot wallet mutated via garbage subpath: %v", data)
	}
}

func TestJoinCodeRotationAndDefaultNode(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	g, raw1, err := ws.createGateway(gatewayInput{Name: "Node A"}, "", now)
	if err != nil || raw1 == "" {
		t.Fatalf("createGateway: raw=%q err=%v", raw1, err)
	}
	raw2, err := ws.issueJoinCode(g.ID, now)
	if err != nil || raw2 == "" || raw2 == raw1 {
		t.Fatalf("issueJoinCode rotation: raw=%q err=%v", raw2, err)
	}
	old, err := db.GetJoinCodeByHash(nodeSecretHash(raw1))
	if err != nil || old.RevokedAt == 0 {
		t.Fatalf("old join code not revoked: %+v %v", old, err)
	}
	fresh, err := db.GetJoinCodeByHash(nodeSecretHash(raw2))
	if err != nil || fresh.RevokedAt != 0 || fresh.UsedAt != 0 {
		t.Fatalf("new join code not valid: %+v %v", fresh, err)
	}
	// Default logical node: created once, flag persisted, idempotent.
	if err := ws.ensureDefaultLogicalNode(g, now); err != nil {
		t.Fatal(err)
	}
	if !g.DefaultNodeDone {
		t.Fatal("DefaultNodeDone not set after successful node save")
	}
	if err := ws.ensureDefaultLogicalNode(g, now); err != nil {
		t.Fatal(err)
	}
	nodes, _ := db.ListLogicalNodes(g.ID)
	if len(nodes) != 1 {
		t.Fatalf("default node duplicated: %d", len(nodes))
	}
}

func TestResellerClientCreationTracksBilling(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	reseller := mtCreateReseller(t, ws, "owner2", database.NodeModeOwn, database.BillingLegacy, 0)
	r19Node(t, ws, "gw-owner2", reseller.ID, "n-owner2")
	client, err := ws.createResellerClient(reseller, resellerClientInput{Name: "u1", Days: 30}, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := db.GetClientRaw(client.ID)
	if err != nil || raw.OwnerResellerID != reseller.ID {
		t.Fatalf("client owner not set: %+v %v", raw, err)
	}
	if _, err := db.GetResellerUserBilling(client.ID); err != nil {
		t.Fatalf("billing record missing: %v", err)
	}
}

func TestNilGuardsDoNotPanic(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	if v := ws.viewGateway(nil, now); v.Nodes == nil {
		t.Fatal("viewGateway(nil) should return an empty view")
	}
	if v := ws.viewReseller(nil, now); v.AllowedPlans == nil {
		t.Fatal("viewReseller(nil) should return an empty view")
	}
	if m := walletView(nil, ws.loadPaygSettings()); m == nil {
		t.Fatal("walletView(nil) should return a zero view")
	}
	if _, err := ws.gatewayAction(nil, "enable", map[string]any{}, now); err == nil {
		t.Fatal("gatewayAction(nil) should error")
	}
}
