package nodeagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeCentral is a programmable join/heartbeat endpoint.
type fakeCentral struct {
	mu        sync.Mutex
	joinResp  map[string]any
	hbQueue   []map[string]any
	hbReqs    []HeartbeatRequest
	joinCodes []string
}

func (f *fakeCentral) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/api/node/join":
			var req JoinRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.joinCodes = append(f.joinCodes, req.JoinCode)
			_ = json.NewEncoder(w).Encode(f.joinResp)
		case "/api/node/heartbeat":
			var req HeartbeatRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.hbReqs = append(f.hbReqs, req)
			resp := map[string]any{"status": "ok", "enabled": true}
			if len(f.hbQueue) > 0 {
				resp = f.hbQueue[0]
				f.hbQueue = f.hbQueue[1:]
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	})
}

func boolPtr(b bool) *bool { return &b }

// gatewayConfigV1: two logical tenants sharing the gateway IP, both with
// the same registered client address (127.0.0.1 in the lab). Gaming-only:
// the second tenant is a legacy social tenant that must migrate to
// gaming (steam proxies, discord never does). Rules are disjoint
// (riot vs steam) so the shared address routes unambiguously.
func gatewayConfigV1() *RemoteConfig {
	return &RemoteConfig{
		ConfigVersion: 1,
		Enabled:       boolPtr(true),
		Tenants: []RemoteTenant{
			{
				TenantID: "gaming-tenant", Enabled: boolPtr(true), Domain: "g.example.com",
				AllowedPlans: []string{"gaming"},
				Rules:        map[string]bool{"enable_steam": false},
				Clients: []RemoteClient{{
					ID: "g1", Name: "Gamer", AllowedIPs: []string{"127.0.0.1"},
					ProfilePlan: "gaming", Enabled: boolPtr(true),
				}},
			},
			{
				TenantID: "legacy-tenant", Enabled: boolPtr(true), Domain: "s.example.com",
				AllowedPlans: []string{"social"},
				Rules:        map[string]bool{"enable_riot": false, "enable_discord": true},
				Clients: []RemoteClient{{
					ID: "s1", Name: "Legacy", AllowedIPs: []string{"127.0.0.1"},
					ProfilePlan: "social", Enabled: boolPtr(true),
				}},
			},
		},
	}
}

func queryDNS(t *testing.T, port int, name string) *dns.Msg {
	t.Helper()
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), dns.TypeA)
	client := &dns.Client{Net: "tcp", Timeout: 2 * time.Second} // TCP: this sandbox blocks UDP sendto (EPERM); UDP bind is covered by preflight
	resp, _, err := client.Exchange(msg, fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("DNS query %s: %v", name, err)
	}
	return resp
}

func answerIP(resp *dns.Msg) string {
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
	}
	return ""
}

func TestGatewayJoinServeDisableTenantAndGlobal(t *testing.T) {
	central := &fakeCentral{joinResp: map[string]any{
		"status": "joined", "node_id": "gw-1", "credential": "gw-credential",
	}}
	srv := httptest.NewServer(central.handler())
	defer srv.Close()

	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	if err := cfg.PreflightBinds(); err != nil {
		t.Fatal(err)
	}
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()

	// Join spends the code once and stores the credential 0600.
	central.joinResp["config"] = gatewayConfigV1()
	if err := agent.joinIfNeeded(context.Background(), "join-code-xyz"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cfg.CredentialFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("credential mode = %o", info.Mode().Perm())
	}
	agent.mu.Lock()
	agent.reconcileLocked()
	serving := agent.serving
	agent.mu.Unlock()
	if !serving {
		t.Fatal("agent not serving after join with enabled config")
	}
	// Status file must not carry the credential or the join code.
	statusRaw, err := os.ReadFile(cfg.statusPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(statusRaw), "gw-credential") || strings.Contains(string(statusRaw), "join-code-xyz") {
		t.Fatal("status file leaks credential/join code")
	}

	// Same registered IP, disjoint rules: the queried domain routes.
	// The legacy social tenant migrated to gaming: steam proxies,
	// discord stays direct even though its snapshot enabled it.
	if got := answerIP(queryDNS(t, cfg.DNSPort, "riotgames.com")); got != "127.0.0.1" {
		t.Fatalf("gaming domain answer = %q, want gateway IP (proxied)", got)
	}
	if got := answerIP(queryDNS(t, cfg.DNSPort, "store.steampowered.com")); got != "127.0.0.1" {
		t.Fatalf("legacy-tenant steam answer = %q, want gateway IP (migrated gaming)", got)
	}
	if resp := queryDNS(t, cfg.DNSPort, "discord.com"); resp.Rcode == dns.RcodeSuccess && answerIP(resp) == "127.0.0.1" {
		t.Fatal("discord.com proxied, want always locked direct")
	}
	// SNI routing picks the same tenants; discord never routes.
	if route, ok := agent.Route("127.0.0.1", "riotgames.com", true, cfg.HTTPSPort); !ok || route.TenantID != "gaming-tenant" {
		t.Fatalf("SNI route riotgames = %+v, %v", route, ok)
	}
	if route, ok := agent.Route("127.0.0.1", "store.steampowered.com", true, cfg.HTTPSPort); !ok || route.TenantID != "legacy-tenant" {
		t.Fatalf("SNI route steam = %+v, %v", route, ok)
	}
	// Discord may resolve to a tenant for direct answers, but the
	// relay gate must refuse it: social is always locked.
	if route, ok := agent.Route("127.0.0.1", "discord.com", true, cfg.HTTPSPort); ok &&
		route.PublicDomainAllowed("discord.com") {
		t.Fatalf("SNI route discord allowed relay: %+v", route)
	}
	if _, ok := agent.Route("127.0.0.9", "riotgames.com", true, cfg.HTTPSPort); ok {
		t.Fatal("unregistered source routed")
	}

	// Heartbeat reports per-tenant usage and the applied version.
	central.mu.Lock()
	central.hbQueue = append(central.hbQueue, map[string]any{"status": "ok", "enabled": true, "config_version": 1})
	central.mu.Unlock()
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	central.mu.Lock()
	hb := central.hbReqs[len(central.hbReqs)-1]
	central.mu.Unlock()
	if hb.ConfigVersion != 1 || len(hb.Tenants) != 2 || hb.Usage.DNSQueries == 0 {
		t.Fatalf("heartbeat usage/version = %+v tenants=%d", hb.Usage, len(hb.Tenants))
	}
	var tenantQueries uint64
	for _, tu := range hb.Tenants {
		tenantQueries += tu.DNSQueries
		if len(tu.ClientUsage) != 1 {
			t.Fatalf("tenant %s client usage = %+v", tu.TenantID, tu.ClientUsage)
		}
	}
	if tenantQueries == 0 {
		t.Fatal("per-tenant DNS usage is zero after queries")
	}

	// Disable ONE logical tenant via config v2: the other keeps serving.
	v2 := gatewayConfigV1()
	v2.ConfigVersion = 2
	v2.Tenants[0].Enabled = boolPtr(false)
	central.mu.Lock()
	central.hbQueue = append(central.hbQueue, map[string]any{
		"status": "ok", "enabled": true, "config_version": 2, "config": v2,
	})
	central.mu.Unlock()
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := answerIP(queryDNS(t, cfg.DNSPort, "store.steampowered.com")); got != "127.0.0.1" {
		t.Fatalf("legacy steam after gaming disable = %q", got)
	}
	resp := queryDNS(t, cfg.DNSPort, "riotgames.com")
	if answerIP(resp) == "127.0.0.1" && resp.Rcode == dns.RcodeSuccess {
		t.Fatal("disabled gaming tenant still proxies riotgames.com")
	}
	if route, ok := agent.Route("127.0.0.1", "riotgames.com", true, cfg.HTTPSPort); ok && route.TenantID == "gaming-tenant" {
		t.Fatal("disabled tenant still receives SNI routes")
	}

	// Stale and invalid snapshots do not move the applied version.
	stale := gatewayConfigV1()
	if err := agent.applyRemoteConfig(stale, true); err != nil {
		t.Fatal(err)
	}
	if v := agent.currentConfigVersion(); v != 2 {
		t.Fatalf("stale config moved version to %d", v)
	}
	invalid := gatewayConfigV1()
	invalid.ConfigVersion = 3
	invalid.Tenants = append(invalid.Tenants, invalid.Tenants[0]) // duplicate tenant
	if err := agent.applyRemoteConfig(invalid, true); err == nil {
		t.Fatal("invalid config applied")
	}
	if v := agent.currentConfigVersion(); v != 2 {
		t.Fatalf("invalid config moved version to %d", v)
	}

	// Global disable: listeners close, heartbeat still works, status clear.
	central.mu.Lock()
	central.hbQueue = append(central.hbQueue, map[string]any{"status": "disabled", "enabled": false})
	central.mu.Unlock()
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	agent.mu.Lock()
	serving, state := agent.serving, agent.state
	agent.mu.Unlock()
	if serving || state != "disabled" {
		t.Fatalf("after global disable serving=%v state=%q", serving, state)
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.HTTPSPort), 500*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("HTTPS listener still accepts after global disable")
	}
	st, err := LoadStatus(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "disabled" || st.Serving || st.ConfigVersion != 2 || len(st.Tenants) != 2 {
		t.Fatalf("status after disable = %+v", st)
	}

	// Re-enable brings the shared listeners back.
	central.mu.Lock()
	central.hbQueue = append(central.hbQueue, map[string]any{"status": "ok", "enabled": true, "config_version": 2})
	central.mu.Unlock()
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := answerIP(queryDNS(t, cfg.DNSPort, "store.steampowered.com")); got != "127.0.0.1" {
		t.Fatalf("legacy steam after re-enable = %q", got)
	}
}

func TestDedicatedRejectsMultipleTenants(t *testing.T) {
	cfg := labConfig(t, map[string]any{"mode": "dedicated"})
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	agent.cred = &Credential{NodeID: "ded-1", Credential: "final", Approved: true}
	if err := agent.applyRemoteConfig(gatewayConfigV1(), true); err == nil ||
		!strings.Contains(err.Error(), "dedicated") {
		t.Fatalf("dedicated multi-tenant error = %v", err)
	}
}

func TestClientSyncPreservesLocalSecretsAndUsage(t *testing.T) {
	cfg := labConfig(t, map[string]any{"mode": "dedicated"})
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	agent.cred = &Credential{NodeID: "ded-1", Credential: "final", Approved: true}

	used := uint64(12345)
	v1 := &RemoteConfig{ConfigVersion: 1, Enabled: boolPtr(true), AllowedPlans: []string{"gaming"},
		Clients: []RemoteClient{{ID: "c1", AllowedIPs: []string{"127.0.0.1"}, ProfilePlan: "gaming",
			TrafficLimitGB: 10, TrafficUsedBytes: &used, Enabled: boolPtr(true)}}}
	if err := agent.applyRemoteConfig(v1, true); err != nil {
		t.Fatal(err)
	}
	tenant := agent.tenants["default"]
	if tenant == nil {
		// Legacy shape names the tenant after the node; unjoined => default.
		for _, tn := range agent.tenants {
			tenant = tn
		}
	}
	before, err := tenant.db.GetClient("c1")
	if err != nil {
		t.Fatal(err)
	}
	if before.Token == "" || before.RegisterSecret == "" || before.TrafficUsedBytes != 12345 {
		t.Fatalf("synced client = token set %v secret set %v used %d", before.Token != "", before.RegisterSecret != "", before.TrafficUsedBytes)
	}
	// v2 without traffic_used_bytes: local usage and secrets survive,
	// quota/IP changes land, removed clients disappear.
	v2 := &RemoteConfig{ConfigVersion: 2, Enabled: boolPtr(true), AllowedPlans: []string{"gaming"},
		Clients: []RemoteClient{{ID: "c1", AllowedIPs: []string{"127.0.0.2"}, ProfilePlan: "gaming",
			TrafficLimitGB: 20, Enabled: boolPtr(true)}}}
	if err := agent.applyRemoteConfig(v2, true); err != nil {
		t.Fatal(err)
	}
	after, err := tenant.db.GetClient("c1")
	if err != nil {
		t.Fatal(err)
	}
	if after.Token != before.Token || after.RegisterSecret != before.RegisterSecret {
		t.Fatal("local token/secret rotated by config sync")
	}
	if after.TrafficUsedBytes != 12345 || after.TrafficLimitGB != 20 || len(after.AllowedIPs) != 1 || after.AllowedIPs[0] != "127.0.0.2" {
		t.Fatalf("synced client after v2 = %+v", after)
	}
	v3 := &RemoteConfig{ConfigVersion: 3, Enabled: boolPtr(true), AllowedPlans: []string{"gaming"}}
	if err := agent.applyRemoteConfig(v3, true); err != nil {
		t.Fatal(err)
	}
	if _, err := tenant.db.GetClient("c1"); err == nil {
		t.Fatal("removed client still present after snapshot without it")
	}
}

func TestCachedConfigDoesNotServeBeforeJoin(t *testing.T) {
	cfg := labConfig(t, nil)
	enabled := true
	if err := storeAppliedConfig(cfg, &appliedConfig{
		ConfigVersion: 1, Enabled: true,
		Config: &RemoteConfig{ConfigVersion: 1, Enabled: &enabled, AllowedPlans: []string{"gaming"}},
	}); err != nil {
		t.Fatal(err)
	}
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	agent.mu.Lock()
	serving, isEnabled := agent.serving, agent.enabled
	agent.mu.Unlock()
	if serving || isEnabled {
		t.Fatalf("unjoined node with cached config serving=%v enabled=%v", serving, isEnabled)
	}
}
