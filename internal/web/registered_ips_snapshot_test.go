package web

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// The logical node's registered IPs ride tenants[] in the gateway
// snapshot (where the node agent authorizes them), not only
// nodes[] where nothing consumed them.
func TestGatewaySnapshotCarriesRegisteredUserIPsInTenants(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	gw := database.Gateway{
		ID: "gw-reg", Name: "gw-reg", Enabled: true, ConfigVersion: 1,
		ApprovalStatus: database.GatewayApproved, CreatedAt: now, UpdatedAt: now,
	}
	if err := ws.db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveLogicalNode(database.LogicalNode{
		ID: "node-reg", GatewayID: gw.ID, TenantID: "tenant-reg",
		Name: "node-reg", Enabled: true, Plan: "gaming",
		RegisteredUserIPs: []string{"198.51.100.0/24", "203.0.113.7"},
		CreatedAt:         now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := ws.gatewayConfigErrBoundary(&gw, now)
	if err != nil {
		t.Fatal(err)
	}
	tenants, _ := cfg["tenants"].([]map[string]any)
	if len(tenants) != 1 {
		t.Fatalf("tenants = %v", cfg["tenants"])
	}
	ips, _ := tenants[0]["registered_user_ips"].([]string)
	if len(ips) != 2 || ips[0] != "198.51.100.0/24" || ips[1] != "203.0.113.7" {
		t.Fatalf("tenants[0].registered_user_ips = %v", tenants[0]["registered_user_ips"])
	}
}
