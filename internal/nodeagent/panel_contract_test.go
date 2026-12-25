package nodeagent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The payloads below are byte-shaped like the Python RMD PANEL
// (panel-host/app.py handle_api_node_join / heartbeat /
// gateway_config), so a field rename on either side fails here.

func TestPanelShapedJoinPending(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "pending_approval", "code": "pending_approval",
			"gateway_id": "gw-uuid-1", "node_id": "gw-uuid-1",
			"approval_status": "pending_approval",
			"enabled":         false, "service_active": false,
			"credential": "provisional-secret", "credential_state": "provisional",
			"heartbeat_interval_seconds": 30, "heartbeat_interval_sec": 30,
			"config_version": 3,
			"config": map[string]any{
				"config_version": 3, "enabled": false,
				"tenants": []any{}, "nodes": []any{}, "users": []any{},
			},
		})
	}))
	defer srv.Close()
	client := &centralClient{baseURL: srv.URL, http: srv.Client()}
	resp, err := client.Join(context.Background(), JoinRequest{
		JoinCode: "rmd_join_x", InstanceID: "inst-1", Mode: ModeGateway,
		Version: "2.2.0", BindIP: "203.0.113.5", PublicIP: "203.0.113.5",
		Ports: map[string]int{"dns": 53, "http": 80, "https": 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.NodeID != "gw-uuid-1" || resp.credentialValue() != "provisional-secret" {
		t.Fatalf("panel join parsed as %+v", resp)
	}
	if resp.heartbeatIntervalSec() != 30 {
		t.Fatalf("heartbeat interval = %d", resp.heartbeatIntervalSec())
	}
	if resp.Config == nil || len(resp.Config.Tenants) != 0 {
		t.Fatalf("pending config must carry no tenants: %+v", resp.Config)
	}
}

func TestPanelHeartbeatAuthCodesFailClosed(t *testing.T) {
	for _, tc := range []struct {
		status string
		code   int
		check  func(*HeartbeatResponse) bool
	}{
		{"invalid_gateway_credential", 401, func(r *HeartbeatResponse) bool { return r.isAuthInvalid() }},
		{"gateway_mismatch", 403, func(r *HeartbeatResponse) bool { return r.isAuthInvalid() }},
		{"instance_mismatch", 403, func(r *HeartbeatResponse) bool { return r.isDuplicate() }},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.code)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": tc.status, "code": tc.status,
				"heartbeat_interval_seconds": 30,
			})
		}))
		client := &centralClient{baseURL: srv.URL, http: srv.Client()}
		resp, err := client.Heartbeat(context.Background(),
			&Credential{NodeID: "gw-1", Credential: "wrong"},
			HeartbeatRequest{NodeID: "gw-1", InstanceID: "inst-1"})
		srv.Close()
		if err != nil {
			t.Fatalf("%s: heartbeat treated as transport error (fail-open): %v", tc.status, err)
		}
		if !tc.check(resp) {
			t.Fatalf("%s: not recognised as fail-closed state", tc.status)
		}
		if resp.desiredEnabled() == nil || *resp.desiredEnabled() {
			t.Fatalf("%s: desiredEnabled must be false", tc.status)
		}
	}
}

func TestPanelConfigNormalizeTenantsClients(t *testing.T) {
	raw := []byte(`{
		"config_version": 7, "enabled": true,
		"tenants": [{
			"tenant_id": "tenant-a", "node_id": "node-uuid",
			"enabled": true, "domain": "a.example.com",
			"sni_domains": ["a.example.com", "cdn.example.com"],
			"allowed_plans": ["gaming", "combined"], "allow_all": false,
			"clients": [{
				"id": "user-uuid", "name": "alice",
				"allowed_ips": ["203.0.113.10/32"],
				"profile_plan": "combined",
				"traffic_limit_gb": 10, "expires_at": 0, "enabled": true
			}, {
				"id": "user-2", "name": "bob",
				"allowed_ips": [], "profile_plan": "gaming",
				"enabled": false
			}]
		}],
		"plans": [{"id": "gaming", "label_en": "Gaming"}]
	}`)
	var cfg RemoteConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	norm, err := cfg.normalize("gw-uuid-1", ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	if len(norm.tenants) != 1 || len(norm.tenants[0].Clients) != 2 {
		t.Fatalf("tenants/clients = %+v", norm.tenants)
	}
	tenant := norm.tenants[0]
	// Legacy combined allowed/profile migrate to gaming.
	if len(tenant.AllowedPlans) != 1 || tenant.AllowedPlans[0] != "gaming" {
		t.Fatalf("allowed_plans = %v, want [gaming]", tenant.AllowedPlans)
	}
	if tenant.Clients[0].ProfilePlan != "gaming" {
		t.Fatalf("client profile = %q, want gaming", tenant.Clients[0].ProfilePlan)
	}
	if tenant.Domain != "a.example.com" || len(tenant.SNIDomains) != 2 {
		t.Fatalf("tenant domains = %q %v", tenant.Domain, tenant.SNIDomains)
	}
	if got := tenant.Clients[0].AllowedIPs; len(got) != 1 || got[0] != "203.0.113.10" {
		t.Fatalf("host CIDR not normalised: %v", got)
	}
	if tenant.Clients[1].IsEnabled() {
		t.Fatal("disabled client parsed as enabled")
	}
	// Wider CIDR must be dropped, never widened to a range.
	cfg.Tenants[0].Clients[0].AllowedIPs = []string{"203.0.113.0/24"}
	normCIDR, err := cfg.normalize("gw-uuid-1", ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	if len(normCIDR.tenants[0].Clients[0].AllowedIPs) != 0 {
		t.Fatalf("wider CIDR kept as allowed_ip: %v", normCIDR.tenants[0].Clients[0].AllowedIPs)
	}
}
