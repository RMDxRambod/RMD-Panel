package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// 1.0.43 regression: relayed per-client usage reported by an external
// node in its heartbeat must land on the client record and show in
// the admin client list (customer saw 0 B while users were active).
func TestNodeHeartbeatClientUsageLandsInPanel(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)

	w := mtReq(t, h, http.MethodPost, "/api/nodes/gateways", `{"name":"turkey"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("create gateway: %d %s", w.Code, w.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	joinCode, _ := created["join_code"].(string)
	gateways, _ := ws.db.ListGateways()
	if len(gateways) != 1 || joinCode == "" {
		t.Fatalf("gateways=%d joinCode empty=%v", len(gateways), joinCode == "")
	}
	gw := gateways[0]

	joinBody := fmt.Sprintf(`{"join_code":%q,"instance_id":"inst-usage","name":"turkey","version":"v1.0.42"}`, joinCode)
	w = mtReq(t, pub, http.MethodPost, "/api/node/join", joinBody, "")
	if w.Code != http.StatusOK {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	prov, _ := decodeBody(t, w)["credential"].(string)
	if prov == "" {
		t.Fatalf("no provisional credential: %s", w.Body.String())
	}
	w = mtReq(t, h, http.MethodPost, "/api/nodes/gateways/"+gw.ID+"/action", `{"action":"approve"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	nodes, _ := ws.db.ListLogicalNodes(gw.ID)
	if len(nodes) != 1 {
		t.Fatalf("logical nodes=%d", len(nodes))
	}
	node := nodes[0]
	client := mtClient(t, ws, "", node.ID, true)

	// First heartbeat (provisional) delivers final credential + config.
	hb := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-usage","config_version":1}`, gw.ID)
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, prov)
	if w.Code != http.StatusOK {
		t.Fatalf("approved heartbeat: %d %s", w.Code, w.Body.String())
	}
	final, _ := decodeBody(t, w)["credential"].(string)
	if final == "" {
		final = prov
	}

	// Node relays traffic for the client and reports cumulative usage.
	const used = 123456789
	hbUsage := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-usage","config_version":1,`+
		`"tenants":[{"tenant_id":%q,"clients":1,"traffic_used_bytes":%d,`+
		`"client_usage":[{"id":%q,"traffic_used_bytes":%d}]}]}`,
		gw.ID, node.TenantID, used, client.ID, used)
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hbUsage, final)
	if w.Code != http.StatusOK {
		t.Fatalf("usage heartbeat: %d %s", w.Code, w.Body.String())
	}

	stored, err := ws.db.GetClientRaw(client.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.TrafficUsedBytes != used {
		t.Fatalf("stored traffic_used_bytes=%d, want %d", stored.TrafficUsedBytes, used)
	}

	// Admin client list must show the same non-zero usage.
	w = mtReq(t, h, http.MethodGet, "/api/clients", "", admin)
	if w.Code != http.StatusOK {
		t.Fatalf("list clients: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), fmt.Sprintf(`"traffic_used_bytes":%d`, used)) {
		t.Fatalf("client list does not show usage %d: %s", used, w.Body.String())
	}
}

// 1.0.43 regression: registering an IP on the panel portal must bump
// the owning gateway's config version so the external node learns the
// registered IP on its next heartbeat. Without the bump the node kept
// the empty allowed-IP list, refused the subscriber, and usage stayed
// 0 B in the panel.
func TestPortalRegisterIPBumpsGatewayConfig(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)

	w := mtReq(t, h, http.MethodPost, "/api/nodes/gateways", `{"name":"turkey"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("create gateway: %d %s", w.Code, w.Body.String())
	}
	gateways, _ := ws.db.ListGateways()
	if len(gateways) != 1 {
		t.Fatalf("gateways=%d", len(gateways))
	}
	gw := gateways[0]
	gw.ApprovalStatus = "approved"
	if err := ws.db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	if err := ws.ensureDefaultLogicalNode(&gw, 1); err != nil {
		t.Fatal(err)
	}
	nodes, _ := ws.db.ListLogicalNodes(gw.ID)
	if len(nodes) != 1 {
		t.Fatalf("logical nodes=%d", len(nodes))
	}
	client := mtClient(t, ws, "", nodes[0].ID, true)
	// mtClient does not set a register secret; backfill like the
	// service does and read the stored record back.
	ws.clients.Reload()
	stored, err := ws.db.GetClientRaw(client.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.RegisterSecret == "" {
		stored.RegisterSecret = "test-register-secret"
		if err := ws.db.SaveClient(*stored); err != nil {
			t.Fatal(err)
		}
		ws.clients.Reload()
	}
	before, _ := ws.db.GetGateway(gw.ID)

	body := fmt.Sprintf(`{"secret":%q,"ip":"198.51.100.7"}`, stored.RegisterSecret)
	w = mtReq(t, pub, http.MethodPost, "/ip/"+stored.Token, body, "")
	if w.Code != http.StatusOK {
		t.Fatalf("portal register: %d %s", w.Code, w.Body.String())
	}
	after, _ := ws.db.GetGateway(gw.ID)
	if after.ConfigVersion <= before.ConfigVersion {
		t.Fatalf("gateway config version %d -> %d, want bump after portal IP registration",
			before.ConfigVersion, after.ConfigVersion)
	}
	// The next snapshot must carry the registered IP to the node.
	cfg := ws.gatewayConfig(after, after.UpdatedAt)
	raw, _ := json.Marshal(cfg)
	if !strings.Contains(string(raw), "198.51.100.7") {
		t.Fatalf("gateway config does not carry registered IP: %s", raw)
	}
}
