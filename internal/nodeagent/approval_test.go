package nodeagent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPendingApprovalFlow(t *testing.T) {
	central := &fakeCentral{joinResp: map[string]any{
		"status": "pending_approval", "node_id": "gw-pending", "pending_token": "pending-secret",
		// A buggy central sending config pre-approval must be ignored.
		"config": gatewayConfigV1(),
	}}
	srv := httptest.NewServer(central.handler())
	defer srv.Close()
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	if err := agent.joinIfNeeded(context.Background(), "short-lived-code"); err != nil {
		t.Fatal(err)
	}
	agent.mu.Lock()
	serving, state, version := agent.serving, agent.state, agent.configVersion
	agent.mu.Unlock()
	if serving || state != "pending_approval" || version != 0 {
		t.Fatalf("pending node serving=%v state=%q version=%d", serving, state, version)
	}
	if len(agent.tenants) != 0 {
		t.Fatalf("pending node applied %d tenants from pre-approval config", len(agent.tenants))
	}
	cred, err := loadCredential(cfg.CredentialFile)
	if err != nil || cred.IsApproved() || !cred.Pending {
		t.Fatalf("pending credential = %+v, %v", cred, err)
	}
	if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.HTTPSPort), 300*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("pending node accepts end-user connections")
	}
	// Identity material exists, key is 0600, fingerprint is in status.
	keyInfo, err := os.Stat(filepath.Join(cfg.DataDir, "node-key.pem"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("node key mode = %v, %v", keyInfo, err)
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, "node-cert.pem")); err != nil {
		t.Fatal("node certificate not generated:", err)
	}
	st, err := LoadStatus(cfg)
	if err != nil || st.State != "pending_approval" || st.Approved || st.KeyFingerprint == "" {
		t.Fatalf("pending status = %+v, %v", st, err)
	}

	// Still pending on heartbeat, config still ignored.
	central.mu.Lock()
	central.hbQueue = append(central.hbQueue, map[string]any{
		"status": "pending_approval", "config": gatewayConfigV1(), "config_version": 1,
	})
	central.mu.Unlock()
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if agent.currentConfigVersion() != 0 || len(agent.tenants) != 0 {
		t.Fatal("config applied while pending")
	}

	// Admin approves: final credential + confirmed domain + config.
	central.mu.Lock()
	central.hbQueue = append(central.hbQueue, map[string]any{
		"status": "approved", "credential": "final-secret", "enabled": true,
		"domain": "gw.example.com", "config_version": 1, "config": gatewayConfigV1(),
	})
	central.mu.Unlock()
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	cred, err = loadCredential(cfg.CredentialFile)
	if err != nil || !cred.IsApproved() || cred.Credential != "final-secret" || cred.Domain != "gw.example.com" {
		t.Fatalf("final credential = %+v, %v", cred, err)
	}
	info, _ := os.Stat(cfg.CredentialFile)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("final credential mode = %o", info.Mode().Perm())
	}
	agent.mu.Lock()
	serving, state = agent.serving, agent.state
	agent.mu.Unlock()
	if !serving || state != "serving" {
		t.Fatalf("approved node serving=%v state=%q", serving, state)
	}
	if got := answerIP(queryDNS(t, cfg.DNSPort, "riotgames.com")); got != "127.0.0.1" {
		t.Fatalf("approved node DNS answer = %q", got)
	}
}

func TestRejectedAndCredentialFailuresFailClosed(t *testing.T) {
	central := &fakeCentral{joinResp: map[string]any{
		"status": "joined", "node_id": "gw-1", "credential": "final-secret",
		"config": gatewayConfigV1(),
	}}
	srv := httptest.NewServer(central.handler())
	defer srv.Close()
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	if err := agent.joinIfNeeded(context.Background(), "code"); err != nil {
		t.Fatal(err)
	}
	agent.mu.Lock()
	agent.reconcileLocked()
	agent.mu.Unlock()

	for _, tc := range []struct{ status, wantState string }{
		{"invalid_credential", "credential_invalid"},
		{"duplicate_credential", "duplicate_credential"},
		{"rejected", "rejected"},
		{"expired", "expired"},
	} {
		central.mu.Lock()
		central.hbQueue = append(central.hbQueue, map[string]any{"status": tc.status})
		central.mu.Unlock()
		if err := agent.heartbeatOnce(context.Background()); err != nil {
			t.Fatalf("%s heartbeat: %v", tc.status, err)
		}
		agent.mu.Lock()
		serving, state := agent.serving, agent.state
		agent.mu.Unlock()
		if serving || state != tc.wantState {
			t.Fatalf("status %s: serving=%v state=%q, want closed/%q", tc.status, serving, state, tc.wantState)
		}
		// Recovery: approved again (renewal may rotate the credential).
		central.mu.Lock()
		central.hbQueue = append(central.hbQueue, map[string]any{
			"status": "approved", "enabled": true, "credential": "final-secret-2", "config_version": 1,
		})
		central.mu.Unlock()
		if err := agent.heartbeatOnce(context.Background()); err != nil {
			t.Fatalf("recovery after %s: %v", tc.status, err)
		}
		agent.mu.Lock()
		serving = agent.serving
		agent.mu.Unlock()
		if !serving {
			t.Fatalf("node did not recover after %s", tc.status)
		}
	}
	cred, _ := loadCredential(cfg.CredentialFile)
	if cred.Credential != "final-secret-2" {
		t.Fatalf("rotated credential not stored: %+v", cred)
	}
}

func TestHeartbeatReconnectKeepsServingCached(t *testing.T) {
	central := &fakeCentral{joinResp: map[string]any{
		"status": "joined", "node_id": "gw-1", "credential": "final-secret",
		"config": gatewayConfigV1(),
	}}
	srv := httptest.NewServer(central.handler())
	defer srv.Close()
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	if err := agent.joinIfNeeded(context.Background(), "code"); err != nil {
		t.Fatal(err)
	}
	agent.mu.Lock()
	agent.reconcileLocked()
	agent.mu.Unlock()

	// Transport failure: offline, still serving the applied config.
	agent.client.baseURL = "http://127.0.0.1:1"
	if err := agent.heartbeatOnce(context.Background()); err == nil {
		t.Fatal("heartbeat to dead central succeeded")
	}
	agent.mu.Lock()
	serving, state := agent.serving, agent.state
	agent.mu.Unlock()
	if !serving || state != "serving" {
		t.Fatalf("cached-serving node serving=%v state=%q", serving, state)
	}
	if got := answerIP(queryDNS(t, cfg.DNSPort, "store.steampowered.com")); got != "127.0.0.1" {
		t.Fatalf("offline DNS answer = %q", got)
	}
	// Reconnect.
	agent.client.baseURL = srv.URL
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	agent.mu.Lock()
	state = agent.state
	agent.mu.Unlock()
	if state != "serving" {
		t.Fatalf("reconnected state = %q", state)
	}
}

func TestSignedOutboundRequests(t *testing.T) {
	var sig, ts, pubHex, fingerprint string
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		sig = r.Header.Get("X-Node-Signature")
		ts = r.Header.Get("X-Node-Timestamp")
		pubHex = r.Header.Get("X-Node-Public-Key")
		fingerprint = r.Header.Get("X-Node-Key-Fingerprint")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "pending_approval", "node_id": "n1", "pending_token": "p"})
	}))
	defer srv.Close()
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	if err := agent.joinIfNeeded(context.Background(), "code"); err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key header = %q", pubHex)
	}
	sigBytes, err := hex.DecodeString(sig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strconv.ParseInt(ts, 10, 64); err != nil {
		t.Fatalf("timestamp header = %q", ts)
	}
	sum := sha256.Sum256(body)
	msg := fmt.Sprintf("%s./api/node/join.%s", ts, hex.EncodeToString(sum[:]))
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(msg), sigBytes) {
		t.Fatal("join signature does not verify")
	}
	pubSum := sha256.Sum256(pub)
	if fingerprint != hex.EncodeToString(pubSum[:]) {
		t.Fatal("fingerprint header mismatch")
	}
	// Join request carries detected identity, not manual cert/IP fields.
	var joinReq JoinRequest
	if err := json.Unmarshal(body, &joinReq); err != nil {
		t.Fatal(err)
	}
	if joinReq.PublicKey == "" || joinReq.CSRPEM == "" || joinReq.BindIP != "127.0.0.1" {
		t.Fatalf("join identity fields = %+v", joinReq)
	}
	if !strings.Contains(joinReq.CSRPEM, "CERTIFICATE REQUEST") {
		t.Fatal("CSR missing from join")
	}
}

func TestPortalSubscriptionAndIPRegistration(t *testing.T) {
	cfg := labConfig(t, map[string]any{"mode": "dedicated", "domain": "node.example.com"})
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	agent.cred = &Credential{NodeID: "ded-1", Credential: "final", Approved: true}
	conf := &RemoteConfig{ConfigVersion: 1, Enabled: boolPtr(true), Tenants: []RemoteTenant{{
		TenantID: "t1", Enabled: boolPtr(true), Domain: "node.example.com",
		AllowedPlans: []string{"combined"},
		Clients: []RemoteClient{{
			ID: "c1", Name: "Sub", AllowedIPs: []string{"127.0.0.2"}, ProfilePlan: "combined",
			Token: "sub-token", RegisterSecret: "reg-secret", Enabled: boolPtr(true),
		}},
	}}}
	if err := agent.applyRemoteConfig(conf, true); err != nil {
		t.Fatal(err)
	}
	// Legacy combined migrates to gaming: games proxy once the IP is
	// registered, social categories never do.
	// Before registration the source is unknown: refused.
	if resp := queryDNS(t, cfg.DNSPort, "riotgames.com"); resp.Rcode == 0 && answerIP(resp) == "127.0.0.1" {
		t.Fatal("unregistered IP proxied before portal registration")
	}
	// Portal page on HTTP 80 via tenant domain Host.
	body := rawHTTP(t, cfg.HTTPPort, "GET /sub/sub-token HTTP/1.1\r\nHost: node.example.com\r\nAccept: application/json\r\n\r\n")
	if !strings.Contains(body, "200") || !strings.Contains(body, `"dns_ip":"127.0.0.1"`) {
		t.Fatalf("portal /sub response = %s", body)
	}
	// Wrong secret: indistinguishable refusal.
	payload := `{"secret":"wrong"}`
	body = rawHTTP(t, cfg.HTTPPort, fmt.Sprintf("POST /ip/sub-token HTTP/1.1\r\nHost: node.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(payload), payload))
	if !strings.Contains(body, "401") {
		t.Fatalf("wrong secret response = %s", body)
	}
	time.Sleep(1100 * time.Millisecond) // portal attempt cooldown
	payload = `{"secret":"reg-secret"}`
	body = rawHTTP(t, cfg.HTTPPort, fmt.Sprintf("POST /ip/sub-token HTTP/1.1\r\nHost: node.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(payload), payload))
	if !strings.Contains(body, `"success":true`) || !strings.Contains(body, `"bound_ip":"127.0.0.1"`) {
		t.Fatalf("register IP response = %s", body)
	}
	if got := answerIP(queryDNS(t, cfg.DNSPort, "riotgames.com")); got != "127.0.0.1" {
		t.Fatalf("gaming after registration = %q", got)
	}
	if resp := queryDNS(t, cfg.DNSPort, "discord.com"); resp.Rcode == 0 && answerIP(resp) == "127.0.0.1" {
		t.Fatal("discord proxied for legacy combined client, want locked direct")
	}
}

func rawHTTP(t *testing.T, port int, req string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestTenantCapsExpiryAndClientDisable(t *testing.T) {
	// Max-clients cap quarantines excess clients; snapshot applies.
	over := gatewayConfigV1()
	over.Tenants[0].Clients = append(over.Tenants[0].Clients, RemoteClient{ID: "g2"})
	over.Tenants[0].MaxClients = 1
	normOver, err := over.normalize("gw", ModeGateway)
	if err != nil {
		t.Fatalf("max_clients normalize error = %v", err)
	}
	if len(normOver.tenants[0].Clients) != 1 || len(normOver.warnings) == 0 {
		t.Fatalf("over-cap clients not quarantined: %+v warnings=%v", normOver.tenants[0].Clients, normOver.warnings)
	}

	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	agent.cred = &Credential{NodeID: "gw-1", Credential: "final", Approved: true}

	// Round 68: tenant traffic cap spent degrades like a
	// client quota -- routing/listener stay up, proxied
	// names refuse, direct + portal continue.
	used := uint64(10 << 20)
	conf := gatewayConfigV1()
	conf.Tenants[0].TrafficLimitBytes = 1 << 20
	conf.Tenants[0].Clients[0].TrafficUsedBytes = &used
	if err := agent.applyRemoteConfig(conf, true); err != nil {
		t.Fatal(err)
	}
	if route, ok := agent.Route("127.0.0.1", "riotgames.com", true, cfg.HTTPSPort); !ok || route.TenantID != "gaming-tenant" {
		t.Fatal("tenant over traffic cap lost routing (round 68 degrade)")
	}
	// Expired tenant + disabled client.
	conf2 := gatewayConfigV1()
	conf2.ConfigVersion = 2
	conf2.Tenants[1].ExpiresAt = FlexUnix(time.Now().Add(-time.Hour).Unix())
	conf2.Tenants[0].Clients[0].Enabled = boolPtr(false)
	if err := agent.applyRemoteConfig(conf2, true); err != nil {
		t.Fatal(err)
	}
	if route, ok := agent.Route("127.0.0.1", "store.steampowered.com", true, cfg.HTTPSPort); ok && route.TenantID == "legacy-tenant" {
		t.Fatal("expired tenant still routed")
	}
	resp := queryDNS(t, cfg.DNSPort, "riotgames.com")
	if resp.Rcode == 0 && answerIP(resp) == "127.0.0.1" {
		t.Fatal("disabled client still proxied")
	}
	// Node-level expiry closes listeners.
	conf3 := gatewayConfigV1()
	conf3.ConfigVersion = 3
	conf3.ExpiresAt = FlexUnix(time.Now().Add(-time.Minute).Unix())
	if err := agent.applyRemoteConfig(conf3, true); err != nil {
		t.Fatal(err)
	}
	agent.mu.Lock()
	serving, state := agent.serving, agent.state
	agent.mu.Unlock()
	if serving || state != "expired" {
		t.Fatalf("node expiry serving=%v state=%q", serving, state)
	}
}
