package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// 1.0.42 audit: the dashboard runtime-reset button posts to
// /api/server/restart, which the web mux never mounted (404).
func TestServerRestartEndpointExists(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)

	w := mtReq(t, h, http.MethodPost, "/api/server/restart", `{}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("restart: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, h, http.MethodGet, "/api/server/restart", ``, admin)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("restart GET: %d %s", w.Code, w.Body.String())
	}
}

// 1.0.42 audit: admin client/policy changes must bump the external
// gateway config version so the node re-pulls fresh state on its
// next heartbeat instead of serving stale users/policies.
func TestAdminChangesBumpGateway(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)

	if err := ws.db.SaveGateway(database.Gateway{ID: "gw-ext", Name: "ext", Enabled: true, ConfigVersion: 1}); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveLogicalNode(database.LogicalNode{ID: "node-ext", GatewayID: "gw-ext", TenantID: "master", Name: "ext", Enabled: true, Plan: "gaming"}); err != nil {
		t.Fatal(err)
	}
	version := func() int64 {
		g, err := ws.db.GetGateway("gw-ext")
		if err != nil {
			t.Fatal(err)
		}
		return g.ConfigVersion
	}

	w := mtReq(t, h, http.MethodPost, "/api/clients", `{"name":"u1","days":30,"node_id":"node-ext"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("create client: %d %s", w.Code, w.Body.String())
	}
	var client map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &client); err != nil {
		t.Fatal(err)
	}
	id, _ := client["id"].(string)
	if id == "" {
		t.Fatalf("client id missing: %s", w.Body.String())
	}

	steps := []struct {
		name, method, path, body string
	}{
		{"toggle", http.MethodPost, "/api/clients/toggle", fmt.Sprintf(`{"id":%q,"enabled":false}`, id)},
		{"renew", http.MethodPost, "/api/clients/renew", fmt.Sprintf(`{"id":%q,"extend_days":5}`, id)},
		{"add ip", http.MethodPost, "/api/clients/add_ip", fmt.Sprintf(`{"id":%q,"ip":"203.0.113.7"}`, id)},
		{"remove ip", http.MethodPost, "/api/clients/remove_ip", fmt.Sprintf(`{"id":%q,"ip":"203.0.113.7"}`, id)},
		{"regenerate uuid", http.MethodPost, "/api/clients/" + id + "/regenerate-uuid", `{}`},
		{"regenerate secret", http.MethodPost, "/api/clients/" + id + "/regenerate-register-secret", `{}`},
		{"reset traffic", http.MethodPost, "/api/clients/" + id + "/reset-traffic", `{}`},
		{"policy", http.MethodPost, "/api/policies", `{"key":"steam","name":"Steam","category":"preset","enabled":false}`},
		{"rules", http.MethodPost, "/api/config/rules", `{"custom_blocked":["ads.example.com"]}`},
		{"delete", http.MethodPost, "/api/clients/delete", fmt.Sprintf(`{"id":%q}`, id)},
	}
	for _, st := range steps {
		before := version()
		w = mtReq(t, h, st.method, st.path, st.body, admin)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", st.name, w.Code, w.Body.String())
		}
		if after := version(); after <= before {
			t.Fatalf("%s did not bump gateway: %d -> %d", st.name, before, after)
		}
	}
}

// 1.0.42 audit: backup must carry subscription themes and the
// public-API record (scoped keys + webhooks), and restore must
// bring them back.
func TestBackupCarriesThemesAndPublicAPI(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	if err := ws.db.SetSettingRaw("sub_themes", json.RawMessage(`{"active_id":"t1","themes":[]}`)); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SetSettingRaw("public_api", json.RawMessage(`{"keys":[],"webhooks":[]}`)); err != nil {
		t.Fatal(err)
	}
	archive, err := service.BuildBackupArchive(ws.db, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	ws2, _, cleanup2 := setupTestWebServer(t)
	defer cleanup2()
	if _, err := service.RestoreBackupArchive(ws2.db, archive, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"sub_themes", "public_api"} {
		raw, ok, err := ws2.db.GetSettingRaw(key)
		if err != nil || !ok || len(raw) == 0 {
			t.Fatalf("restored %s missing: ok=%v err=%v", key, ok, err)
		}
	}
}
