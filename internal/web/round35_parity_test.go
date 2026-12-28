package web

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 35 parity remainder: bot-panel buttons for backend
// actions, host client-create fields on the server panel, and
// gateway/logical-node writes in the public API.

func TestR35BotPanelButtonsExist(t *testing.T) {
	portal, err := os.ReadFile("reseller_portal.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{
		"bulk_price", "bulk_users", "callback_reset",
		"gateway_test", "join_test",
	} {
		if !strings.Contains(string(portal), "panelAction('"+action+"'") &&
			!strings.Contains(string(portal), `panelAction("`+action+`"`) {
			t.Errorf("reseller portal has no UI call for %s", action)
		}
		if !resellerSalesPanelActions[action] {
			t.Errorf("reseller backend allowlist missing %s", action)
		}
	}
	master, err := os.ReadFile("../../frontend/src/pages/BotWebPanel.tsx")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(master), "callback_reset") {
		t.Error("master bot panel has no callback_reset button")
	}
}

func TestR35MasterClientCreateHostFields(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	tok := mtAdminToken(t, h)

	w := mtReq(t, h, http.MethodPost, "/api/clients/add",
		`{"username":"parity-user","customer":"Acme","months":1,"days":5,`+
			`"traffic_limit_gb":12.5,"max_clients":2,`+
			`"allowed_ips":["203.0.113.10","203.0.113.11"],`+
			`"enabled":false,"download_enabled":false,`+
			`"traffic_reset_cycle":"monthly","note":"hello"}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	id, _ := r34Body(t, w)["id"].(string)
	stored, err := ws.clients.GetClient(id)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Name != "parity-user" || stored.Customer != "Acme" ||
		stored.Enabled || stored.Note != "hello" ||
		stored.TrafficLimitGB != 12.5 ||
		len(stored.AllowedIPs) != 2 {
		t.Fatalf("stored = %+v", stored)
	}
	for _, p := range stored.CustomPolicies {
		if p == "enable_downloads" {
			t.Fatal("download_enabled=false still stored enable_downloads")
		}
	}
	if stored.ExpiresAt.Before(time.Now().AddDate(0, 1, 3)) {
		t.Fatalf("months+days expiry = %v", stored.ExpiresAt)
	}
	// Over-cap IP list and a duplicate of a live registered IP
	// refuse (a disabled record's address is free by design).
	if w := mtReq(t, h, http.MethodPost, "/api/clients/add",
		`{"name":"live","days":30,"max_clients":1,"allowed_ips":["203.0.113.30"]}`,
		tok); w.Code != http.StatusOK {
		t.Fatalf("live create = %d %s", w.Code, w.Body.String())
	}
	for _, body := range []string{
		`{"name":"x","days":30,"max_clients":1,"allowed_ips":["198.51.100.1","198.51.100.2"]}`,
		`{"name":"y","days":30,"max_clients":2,"allowed_ips":["203.0.113.30"]}`,
		`{"name":"z","days":30,"allowed_ips":["224.0.0.1"]}`,
	} {
		if w := mtReq(t, h, http.MethodPost, "/api/clients/add", body, tok); w.Code == http.StatusOK {
			t.Fatalf("create %s accepted", body)
		}
	}
}

func TestR35PublicAPIGatewayAndNodeWrite(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()

	// A read-only key cannot write gateways.
	w := pubReq(t, h, "POST", "/api/v1/api-keys",
		`{"name":"ro","scopes":["read"],"rate_per_min":300}`, pubMasterKey, nil)
	roKey, _ := pubData(t, w)["api_key"].(string)
	w = pubReq(t, h, "POST", "/api/v1/gateways", `{"name":"nope"}`, roKey, nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("read-only gateway create = %d %s", w.Code, w.Body.String())
	}
	// A nodes:write key can.
	w = pubReq(t, h, "POST", "/api/v1/api-keys",
		`{"name":"nw","scopes":["read","nodes:write"],"rate_per_min":300}`, pubMasterKey, nil)
	nwKey, _ := pubData(t, w)["api_key"].(string)
	w = pubReq(t, h, "POST", "/api/v1/gateways",
		`{"name":"tr-1","server_ip":"203.0.113.50"}`, nwKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("gateway create = %d %s", w.Code, w.Body.String())
	}
	data := pubData(t, w)
	gw, _ := data["gateway"].(map[string]any)
	gwID, _ := gw["id"].(string)
	if gwID == "" || data["join_code"] == "" || data["join_code"] == nil {
		t.Fatalf("create response missing gateway/join_code: %s", w.Body.String())
	}
	// Partial patch keeps the name.
	w = pubReq(t, h, "PATCH", "/api/v1/gateways/"+gwID,
		`{"domain":"dns.example.com"}`, nwKey, nil)
	if w.Code != http.StatusOK || pubData(t, w)["gateway"].(map[string]any)["name"] != "tr-1" {
		t.Fatalf("gateway patch = %d %s", w.Code, w.Body.String())
	}
	// Private server IP refused.
	w = pubReq(t, h, "PATCH", "/api/v1/gateways/"+gwID,
		`{"server_ip":"192.168.1.1"}`, nwKey, nil)
	if w.Code == http.StatusOK {
		t.Fatal("private server_ip accepted")
	}
	// Code-push actions stay panel-only.
	for _, action := range []string{"update-directive", "update-latest", "reinstall", "benchmark"} {
		w = pubReq(t, h, "POST", "/api/v1/gateways/"+gwID+"/action",
			`{"action":"`+action+`"}`, nwKey, nil)
		if w.Code != http.StatusForbidden {
			t.Fatalf("action %s = %d, want 403", action, w.Code)
		}
	}
	// Join-code rotation returns a fresh one-time code.
	w = pubReq(t, h, "POST", "/api/v1/gateways/"+gwID+"/action",
		`{"action":"join-code"}`, nwKey, nil)
	if w.Code != http.StatusOK || pubData(t, w)["join_code"] == nil {
		t.Fatalf("join-code action = %d %s", w.Code, w.Body.String())
	}
	// Logical node create/patch/action/delete.
	w = pubReq(t, h, "POST", "/api/v1/nodes",
		`{"gateway_id":"`+gwID+`","name":"eu-1","tenant_id":"eu1"}`, nwKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("node create = %d %s", w.Code, w.Body.String())
	}
	nodeID, _ := pubData(t, w)["node"].(map[string]any)["id"].(string)
	if nodeID == "" {
		t.Fatalf("node create response: %s", w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v1/nodes/"+nodeID+"/action",
		`{"action":"disable"}`, nwKey, nil)
	if w.Code != http.StatusOK || pubData(t, w)["node"].(map[string]any)["enabled"] != false {
		t.Fatalf("node disable = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "DELETE", "/api/v1/nodes/"+nodeID, "", nwKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("node delete = %d %s", w.Code, w.Body.String())
	}
	// Gateway delete cascades; the built-in gateway refuses.
	w = pubReq(t, h, "DELETE", "/api/v1/gateways/"+gwID, "", nwKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("gateway delete = %d %s", w.Code, w.Body.String())
	}
	if g, _ := ws.db.GetGateway(gwID); g != nil {
		t.Fatal("gateway still stored after delete")
	}
	ws.ensureDefaultNode(time.Now().Unix())
	gateways, _ := ws.db.ListGateways()
	for i := range gateways {
		if isInternalGateway(&gateways[i]) {
			w = pubReq(t, h, "DELETE", "/api/v1/gateways/"+gateways[i].ID, "", nwKey, nil)
			if w.Code != http.StatusForbidden {
				t.Fatalf("internal gateway delete = %d, want 403", w.Code)
			}
		}
	}
}

func TestR35ResellerEditParityAndGrandfather(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	r := mtCreateReseller(t, ws, "r35-reseller",
		database.NodeModeMaster, database.BillingPayg, 0)
	// Fund the PAYG wallet so creates are active.
	wallet, _ := ws.db.GetResellerWallet(r.ID)
	wallet.BalanceMicro = 100_000_000 * paygMicro
	if err := ws.db.SaveResellerWallet(*wallet); err != nil {
		t.Fatal(err)
	}
	ws.ensureDefaultNode(time.Now().Unix())
	reseller0, _ := ws.db.GetReseller(r.ID)
	reseller0.AllowedNodeIDs = []string{database.DefaultInternalNodeID}
	if err := ws.db.SaveReseller(*reseller0); err != nil {
		t.Fatal(err)
	}
	tok := mtResellerToken(t, h, "r35-reseller")

	w := mtReq(t, h, http.MethodPost, "/api/reseller/clients",
		`{"name":"buyer1","customer":"Cust","months":1,"max_clients":2,`+
			`"allowed_ips":["185.51.200.20"],"download_enabled":true,`+
			`"traffic_reset_cycle":"weekly","note":"n1"}`, tok)
	if w.Code != http.StatusOK && w.Code != http.StatusCreated {
		t.Fatalf("reseller create = %d %s", w.Code, w.Body.String())
	}
	clients, _ := ws.db.ListClientsRaw()
	var mine *database.Client
	for i := range clients {
		if clients[i].OwnerResellerID == r.ID {
			mine = &clients[i]
		}
	}
	if mine == nil || mine.Customer != "Cust" || mine.Note != "n1" ||
		mine.TrafficResetCycle != "weekly" || len(mine.AllowedIPs) != 1 {
		t.Fatalf("stored reseller client = %+v", mine)
	}
	foundDownloads := false
	for _, p := range mine.CustomPolicies {
		if p == "enable_downloads" {
			foundDownloads = true
		}
	}
	if !foundDownloads {
		t.Fatalf("download_enabled=true not stored: %v", mine.CustomPolicies)
	}

	// Edit filters locked policies like create does.
	w = mtReq(t, h, http.MethodPut, "/api/reseller/clients/"+mine.ID,
		`{"custom_policies":["enable_riot","enable_downloads","enable_discord"],`+
			`"customer":"Cust2","download_enabled":false}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("reseller edit = %d %s", w.Code, w.Body.String())
	}
	fresh, _ := ws.db.GetClient(mine.ID)
	for _, p := range fresh.CustomPolicies {
		if p == "enable_discord" || p == "enable_downloads" {
			t.Fatalf("edit stored unfiltered policy %q in %v", p, fresh.CustomPolicies)
		}
	}
	if fresh.Customer != "Cust2" {
		t.Fatalf("customer edit lost: %+v", fresh)
	}

	// Grandfather: plan removed from allowed list; extending via
	// months or exact expiry must refuse, plain edit must pass.
	reseller, _ := ws.db.GetReseller(r.ID)
	reseller.AllowedPlans = []string{"something-else"}
	if err := ws.db.SaveReseller(*reseller); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"months":12}`,
		`{"expires_at":"2099-01-01T00:00:00Z"}`,
		`{"days":365}`,
	} {
		if w := mtReq(t, h, http.MethodPut,
			"/api/reseller/clients/"+mine.ID, body, tok); w.Code == http.StatusOK {
			t.Fatalf("grandfather extension %s accepted", body)
		}
	}
	if w := mtReq(t, h, http.MethodPut,
		"/api/reseller/clients/"+mine.ID, `{"note":"still ok"}`, tok); w.Code != http.StatusOK {
		t.Fatalf("plain grandfather edit = %d %s", w.Code, w.Body.String())
	}
}
