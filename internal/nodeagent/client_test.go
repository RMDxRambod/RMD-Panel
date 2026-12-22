package nodeagent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJoinAndHeartbeatClient(t *testing.T) {
	var joinReq JoinRequest
	var hbReq HeartbeatRequest
	var hbAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/node/join":
			if err := json.NewDecoder(r.Body).Decode(&joinReq); err != nil {
				t.Error(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "joined", "node_id": "node-1", "credential": "cred-secret",
				"heartbeat_interval_sec": 15,
				"config":                 map[string]any{"config_version": 1, "enabled": true, "tenants": []any{}},
			})
		case "/api/node/heartbeat":
			hbAuth = r.Header.Get("Authorization")
			if err := json.NewDecoder(r.Body).Decode(&hbReq); err != nil {
				t.Error(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "ok", "enabled": true, "config_version": 1,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := &centralClient{baseURL: srv.URL, http: srv.Client()}
	join, err := client.Join(context.Background(), JoinRequest{
		JoinCode: "one-time-code", InstanceID: "inst-1", Mode: ModeGateway,
		Version: "vtest", BindIP: "203.0.113.10", PublicIP: "203.0.113.10",
		Ports: map[string]int{"dns": 53, "http": 80, "https": 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if join.NodeID != "node-1" || join.credentialValue() != "cred-secret" || join.Config == nil || join.Config.ConfigVersion != 1 {
		t.Fatalf("join response = %+v", join)
	}
	if joinReq.JoinCode != "one-time-code" || joinReq.InstanceID != "inst-1" || joinReq.Ports["dns"] != 53 {
		t.Fatalf("join request = %+v", joinReq)
	}

	cred := &Credential{NodeID: "node-1", Credential: "cred-secret", InstanceID: "inst-1"}
	resp, err := client.Heartbeat(context.Background(), cred, HeartbeatRequest{
		NodeID: "node-1", InstanceID: "inst-1", Mode: ModeGateway, Version: "vtest",
		BindIP: "203.0.113.10", PublicIP: "203.0.113.10", State: "serving",
		Enabled: true, Serving: true, ConfigVersion: 1,
		Usage:   NodeUsage{BootID: "b1", DNSQueries: 42},
		Tenants: []TenantUsage{{TenantID: "t1", Enabled: true, DNSQueries: 42}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.desiredEnabled() == nil || !*resp.desiredEnabled() {
		t.Fatalf("heartbeat desiredEnabled = %v", resp.desiredEnabled())
	}
	if hbAuth != "Bearer cred-secret" {
		t.Fatalf("heartbeat Authorization = %q", hbAuth)
	}
	if hbReq.Usage.DNSQueries != 42 || len(hbReq.Tenants) != 1 || hbReq.ConfigVersion != 1 {
		t.Fatalf("heartbeat request = %+v", hbReq)
	}
}

func TestHeartbeatDisabledIsNotAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "disabled"})
	}))
	defer srv.Close()
	client := &centralClient{baseURL: srv.URL, http: srv.Client()}
	resp, err := client.Heartbeat(context.Background(),
		&Credential{NodeID: "n", Credential: "c"}, HeartbeatRequest{NodeID: "n"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.desiredEnabled() == nil || *resp.desiredEnabled() {
		t.Fatalf("disabled heartbeat desiredEnabled = %v", resp.desiredEnabled())
	}
}

func TestJoinRefusalDoesNotEchoCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "invalid_code", "error": "code already used"})
	}))
	defer srv.Close()
	client := &centralClient{baseURL: srv.URL, http: srv.Client()}
	_, err := client.Join(context.Background(), JoinRequest{JoinCode: "super-secret-code", InstanceID: "i"})
	if err == nil {
		t.Fatal("join refusal accepted")
	}
	if strings.Contains(err.Error(), "super-secret-code") {
		t.Fatalf("join error echoes the code: %v", err)
	}
}

func TestCentralEndpointIsNotEmbedded(t *testing.T) {
	// No panel address is baked into the binary: without panel_url /
	// RMD_PANEL_URL the client has no endpoint and validation fails
	// with a clear message.
	client := newCentralClient("")
	if client.baseURL != "" {
		t.Fatalf("panel address embedded in binary: %q", client.baseURL)
	}
	if err := validateBaseURL(client.baseURL); err == nil {
		t.Fatal("empty panel address accepted")
	}
	if err := validateBaseURL("https://panel.example.com"); err != nil {
		t.Fatalf("https panel address rejected: %v", err)
	}
	if err := validateBaseURL("http://203.0.113.10"); err == nil {
		t.Fatal("plain http to a routable address accepted for the credential channel")
	}
	if err := validateBaseURL("http://127.0.0.1:8080"); err != nil {
		t.Fatalf("loopback http (tests) rejected: %v", err)
	}
}
