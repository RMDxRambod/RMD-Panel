package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakePanel is one customer's panel: it records every join/heartbeat
// it receives so a test can prove a node only ever talked to its own
// panel, with its own code, instance_id, key and credential.
type fakePanel struct {
	mu         sync.Mutex
	joinResp   map[string]any
	joinHTTP   int
	hbQueue    []map[string]any
	joins      []fakeJoin
	heartbeats []fakeHeartbeat
}

type fakeJoin struct {
	req         JoinRequest
	fingerprint string
}

type fakeHeartbeat struct {
	req         HeartbeatRequest
	auth        string
	fingerprint string
}

func (f *fakePanel) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/api/node/join":
			var req JoinRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.joins = append(f.joins, fakeJoin{req: req, fingerprint: r.Header.Get("X-Node-Key-Fingerprint")})
			if f.joinHTTP != 0 {
				w.WriteHeader(f.joinHTTP)
			}
			_ = json.NewEncoder(w).Encode(f.joinResp)
		case "/api/node/heartbeat":
			var req HeartbeatRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.heartbeats = append(f.heartbeats, fakeHeartbeat{
				req: req, auth: r.Header.Get("Authorization"),
				fingerprint: r.Header.Get("X-Node-Key-Fingerprint"),
			})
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

func (f *fakePanel) queueHB(resp map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hbQueue = append(f.hbQueue, resp)
}

func (f *fakePanel) joinCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.joins)
}

func (f *fakePanel) hbCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.heartbeats)
}

func (f *fakePanel) lastJoin() fakeJoin {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.joins[len(f.joins)-1]
}

func (f *fakePanel) lastHB() fakeHeartbeat {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.heartbeats[len(f.heartbeats)-1]
}

// multiPanelLabConfig writes a two-panel gateway config (alpha/beta)
// on loopback lab ports plus the two join code files, and loads it.
func multiPanelLabConfig(t *testing.T, alphaURL, betaURL string) (*InstanceConfig, string) {
	t.Helper()
	ports := freeTCPPorts(t, 3)
	path := writeInstanceConfig(t, map[string]any{
		"bind_ip":                 "127.0.0.1",
		"dns_port":                ports[0],
		"http_port":               ports[1],
		"https_port":              ports[2],
		"game_chat_tls_port":      -1,
		"game_chat_xmpp_port":     -1,
		"riot_rtm_port":           -1,
		"riot_patcher_port":       -1,
		"allow_nonstandard_ports": true,
		"upstreams":               []string{"127.0.0.1:9"},
		"heartbeat_interval_sec":  5,
		"panels": []map[string]any{
			{"name": "alpha", "panel_url": alphaURL, "data_dir": "alpha-data", "join_code_file": "alpha.join"},
			{"name": "beta", "panel_url": betaURL, "data_dir": "beta-data", "join_code_file": "beta.join"},
		},
	})
	dir := filepath.Dir(path)
	if err := os.WriteFile(filepath.Join(dir, "alpha.join"), []byte("alpha-code\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "beta.join"), []byte("beta-code\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadInstanceConfig(path)
	if err != nil {
		t.Fatalf("load multi-panel config: %v", err)
	}
	return cfg, dir
}

// panelTenantConfig is one panel's snapshot: the SAME tenant_id and
// client id on both panels, disjoint game rules so the shared client
// address routes by domain to exactly one customer's node.
func panelTenantConfig(version int64, name, domain, ruleOff, clientName, token string, clientUsed uint64) *RemoteConfig {
	return &RemoteConfig{
		ConfigVersion: version,
		Enabled:       boolPtr(true),
		Tenants: []RemoteTenant{{
			TenantID: "node-1", Name: name, Enabled: boolPtr(true), Domain: domain,
			AllowedPlans: []string{"gaming"},
			Rules:        map[string]bool{ruleOff: false},
			Clients: []RemoteClient{{
				ID: "c1", Name: clientName, AllowedIPs: []string{"127.0.0.1"},
				ProfilePlan: "gaming", Enabled: boolPtr(true),
				Token: token, RegisterSecret: "secret-" + token,
				TrafficUsedBytes: &clientUsed,
			}},
		}},
	}
}

func alphaConfig(version int64) *RemoteConfig {
	return panelTenantConfig(version, "نود آلفا", "alpha.example.com", "enable_steam", "مشتری آلفا", "alpha-token", 111)
}

func betaConfig(version int64) *RemoteConfig {
	return panelTenantConfig(version, "نود بتا", "beta.example.com", "enable_riot", "مشتری بتا", "beta-token", 222)
}

func assertProxied(t *testing.T, cfg *InstanceConfig, domain string) {
	t.Helper()
	if got := answerIP(queryDNS(t, cfg.DNSPort, domain)); got != "127.0.0.1" {
		t.Fatalf("%s answer = %q, want gateway IP (proxied by its own node)", domain, got)
	}
}

func assertNotProxied(t *testing.T, cfg *InstanceConfig, domain string) {
	t.Helper()
	resp := queryDNS(t, cfg.DNSPort, domain)
	if resp.Rcode == dns.RcodeSuccess && answerIP(resp) == "127.0.0.1" {
		t.Fatalf("%s proxied, want not proxied by the other customer's node", domain)
	}
}

func panelStatus(t *testing.T, cfg *InstanceConfig, name string) PanelStatus {
	t.Helper()
	st, err := LoadStatus(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range st.Panels {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("status has no panel %q: %+v", name, st.Panels)
	return PanelStatus{}
}

func tenantStatusByPanel(t *testing.T, cfg *InstanceConfig, panel string) TenantStatus {
	t.Helper()
	st, err := LoadStatus(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, ts := range st.Tenants {
		if ts.Panel == panel {
			return ts
		}
	}
	t.Fatalf("status has no tenant for panel %q: %+v", panel, st.Tenants)
	return TenantStatus{}
}

// Two customers, two panels, one server, one gateway process: each
// node joins/heartbeats only its own panel, users route only to
// their own node, usage stays separate, and disabling / rejecting /
// expiring / deleting one panel's node never closes the other.
func TestTwoPanelsTwoNodesOneGateway(t *testing.T) {
	alphaPanel := &fakePanel{joinResp: map[string]any{
		"status": "pending_approval", "node_id": "alpha-node", "pending_token": "alpha-pending",
		"config": alphaConfig(1), // must be ignored while pending
	}}
	betaPanel := &fakePanel{joinResp: map[string]any{
		"status": "joined", "node_id": "beta-node", "credential": "beta-credential",
		"config": betaConfig(1),
	}}
	alphaSrv := httptest.NewServer(alphaPanel.handler())
	defer alphaSrv.Close()
	betaSrv := httptest.NewServer(betaPanel.handler())
	defer betaSrv.Close()

	cfg, dir := multiPanelLabConfig(t, alphaSrv.URL, betaSrv.URL)
	if cfg.Mode != ModeGateway || len(cfg.Panels) != 2 {
		t.Fatalf("multi-panel defaults = mode %s panels %d", cfg.Mode, len(cfg.Panels))
	}
	if cfg.Panels[0].DataDir != filepath.Join(dir, "alpha-data") ||
		cfg.Panels[1].DataDir != filepath.Join(dir, "beta-data") ||
		cfg.Panels[0].JoinCodeFile != filepath.Join(dir, "alpha.join") {
		t.Fatalf("panel paths not resolved per connection: %+v", cfg.Panels)
	}

	agent := NewAgent(cfg)
	if err := cfg.PreflightBinds(); err != nil {
		t.Fatal(err)
	}
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	agentOpen := true
	defer func() {
		if agentOpen {
			agent.shutdown()
		}
	}()

	if err := agent.joinAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Each join code went only to its own panel, and both files are gone.
	if alphaPanel.joinCount() != 1 || betaPanel.joinCount() != 1 {
		t.Fatalf("join counts alpha=%d beta=%d", alphaPanel.joinCount(), betaPanel.joinCount())
	}
	alphaJoin, betaJoin := alphaPanel.lastJoin(), betaPanel.lastJoin()
	if alphaJoin.req.JoinCode != "alpha-code" || betaJoin.req.JoinCode != "beta-code" {
		t.Fatalf("join codes crossed panels: alpha=%q beta=%q", alphaJoin.req.JoinCode, betaJoin.req.JoinCode)
	}
	if alphaJoin.req.InstanceID == "" || alphaJoin.req.InstanceID == betaJoin.req.InstanceID {
		t.Fatalf("instance_ids not separate: %q %q", alphaJoin.req.InstanceID, betaJoin.req.InstanceID)
	}
	if alphaJoin.fingerprint == "" || alphaJoin.fingerprint == betaJoin.fingerprint ||
		alphaJoin.req.PublicKey == betaJoin.req.PublicKey {
		t.Fatal("Ed25519 identities not separate per panel")
	}
	for _, f := range []string{"alpha.join", "beta.join"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("join code file %s not deleted after successful join", f)
		}
	}
	// Credentials and keys live in separate data dirs.
	alphaCred, err := os.ReadFile(filepath.Join(dir, "alpha-data", "node-credential.json"))
	if err != nil {
		t.Fatal(err)
	}
	betaCred, err := os.ReadFile(filepath.Join(dir, "beta-data", "node-credential.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(alphaCred), "alpha-node") || strings.Contains(string(alphaCred), "beta") {
		t.Fatalf("alpha credential file = %s", alphaCred)
	}
	if !strings.Contains(string(betaCred), "beta-credential") || strings.Contains(string(betaCred), "alpha") {
		t.Fatalf("beta credential file = %s", betaCred)
	}
	alphaKey, _ := os.ReadFile(filepath.Join(dir, "alpha-data", "node-key.pem"))
	betaKey, _ := os.ReadFile(filepath.Join(dir, "beta-data", "node-key.pem"))
	if len(alphaKey) == 0 || bytes.Equal(alphaKey, betaKey) {
		t.Fatal("node keys not separate per panel")
	}

	// Beta serves while alpha is pending approval; alpha's users get
	// nothing from beta's node.
	agent.mu.Lock()
	agent.reconcileLocked()
	serving := agent.serving
	agent.mu.Unlock()
	if !serving {
		t.Fatal("gateway not serving beta while alpha pending")
	}
	assertProxied(t, cfg, "store.steampowered.com")
	assertNotProxied(t, cfg, "riotgames.com")
	if ps := panelStatus(t, cfg, "alpha"); ps.State != "pending_approval" || ps.Serving {
		t.Fatalf("alpha panel status while pending = %+v", ps)
	}
	if ps := panelStatus(t, cfg, "beta"); ps.State != "serving" || !ps.Serving {
		t.Fatalf("beta panel status = %+v", ps)
	}

	// Alpha's admin approves: final credential + config v1 (same
	// version number beta already applied — versions are per panel).
	alphaPanel.queueHB(map[string]any{
		"status": "approved", "credential": "alpha-credential", "enabled": true,
		"domain": "alpha.example.com", "config_version": 1, "config": alphaConfig(1),
	})
	if err := agent.heartbeatPanelOnce(context.Background(), "alpha"); err != nil {
		t.Fatal(err)
	}
	if betaPanel.hbCount() != 0 {
		t.Fatal("alpha heartbeat reached beta panel")
	}
	alphaHB := alphaPanel.lastHB()
	if alphaHB.auth != "Bearer alpha-pending" || len(alphaHB.req.Tenants) != 0 ||
		alphaHB.req.InstanceID != alphaJoin.req.InstanceID || alphaHB.fingerprint != alphaJoin.fingerprint {
		t.Fatalf("alpha pending heartbeat = auth %q tenants %d instance %q", alphaHB.auth, len(alphaHB.req.Tenants), alphaHB.req.InstanceID)
	}
	assertProxied(t, cfg, "riotgames.com")
	assertProxied(t, cfg, "store.steampowered.com")
	// Same tenant_id on both panels, distinct internal routes.
	riotRoute, ok := agent.Route("127.0.0.1", "riotgames.com", true, cfg.HTTPSPort)
	if !ok || riotRoute.TenantID != "alpha/node-1" {
		t.Fatalf("riot route = %+v, %v", riotRoute, ok)
	}
	steamRoute, ok := agent.Route("127.0.0.1", "store.steampowered.com", true, cfg.HTTPSPort)
	if !ok || steamRoute.TenantID != "beta/node-1" {
		t.Fatalf("steam route = %+v, %v", steamRoute, ok)
	}
	// Portal tokens resolve to their own tenant only.
	body := rawHTTP(t, cfg.HTTPPort, "GET /sub/alpha-token HTTP/1.1\r\nHost: alpha.example.com\r\nAccept: application/json\r\n\r\n")
	if !strings.Contains(body, "مشتری آلفا") || !strings.Contains(body, "alpha.example.com") || strings.Contains(body, "مشتری بتا") {
		t.Fatalf("alpha portal = %s", body)
	}
	body = rawHTTP(t, cfg.HTTPPort, "GET /sub/beta-token HTTP/1.1\r\nHost: beta.example.com\r\nAccept: application/json\r\n\r\n")
	if !strings.Contains(body, "مشتری بتا") || strings.Contains(body, "مشتری آلفا") {
		t.Fatalf("beta portal = %s", body)
	}

	// Relayed usage lands on each node separately.
	riotRoute.OnTraffic(3 << 20)
	steamRoute.OnTraffic(512 << 10)

	// Heartbeat both: each panel sees only its own tenant (original
	// tenant_id), client and usage.
	if err := agent.heartbeatOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	alphaHB, betaHB := alphaPanel.lastHB(), betaPanel.lastHB()
	if alphaHB.auth != "Bearer alpha-credential" || betaHB.auth != "Bearer beta-credential" {
		t.Fatalf("heartbeat credentials crossed: %q %q", alphaHB.auth, betaHB.auth)
	}
	checkHB := func(hb fakeHeartbeat, wantRelay uint64, wantClientUsed uint64, banned ...string) {
		t.Helper()
		if len(hb.req.Tenants) != 1 || hb.req.Tenants[0].TenantID != "node-1" {
			t.Fatalf("heartbeat tenants = %+v, want only node-1 (original id)", hb.req.Tenants)
		}
		tu := hb.req.Tenants[0]
		if tu.RelayBytes != wantRelay || len(tu.ClientUsage) != 1 ||
			tu.ClientUsage[0].ID != "c1" || tu.ClientUsage[0].TrafficUsedBytes != wantClientUsed {
			t.Fatalf("heartbeat tenant usage = %+v", tu)
		}
		if hb.req.Usage.BytesSent != wantRelay || hb.req.ConfigVersion != 1 {
			t.Fatalf("heartbeat node usage/version = %+v v%d", hb.req.Usage, hb.req.ConfigVersion)
		}
		raw, _ := json.Marshal(hb.req)
		for _, b := range banned {
			if strings.Contains(string(raw), b) {
				t.Fatalf("heartbeat leaks %q: %s", b, raw)
			}
		}
	}
	checkHB(alphaHB, 3<<20, 111, "نود بتا", "مشتری بتا", "beta-token", "beta-node")
	checkHB(betaHB, 512<<10, 222, "نود آلفا", "مشتری آلفا", "alpha-token", "alpha-node")

	// Seller status/report: node name + online + usage only.
	if ts := tenantStatusByPanel(t, cfg, "alpha"); ts.TenantID != "node-1" || !ts.Online ||
		ts.UsageTodayBytes != 3<<20 || ts.UsageTotalBytes != 3<<20 {
		t.Fatalf("alpha tenant status = %+v", ts)
	}
	if ts := tenantStatusByPanel(t, cfg, "beta"); ts.UsageTodayBytes != 512<<10 || !ts.Online {
		t.Fatalf("beta tenant status = %+v", ts)
	}
	st, err := LoadStatus(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var report bytes.Buffer
	if err := printUsageReport(&report, cfg, st, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	text := report.String()
	for _, want := range []string{"نود آلفا", "نود بتا", "آنلاین", "مصرف امروز: 3 مگابایت", "مصرف امروز: 512 کیلوبایت"} {
		if !strings.Contains(text, want) {
			t.Fatalf("seller report missing %q:\n%s", want, text)
		}
	}
	for _, banned := range []string{"127.0.0.1", "مشتری آلفا", "مشتری بتا", "alpha-token", "beta-token", "alpha.example.com", "beta.example.com", "/sub/"} {
		if strings.Contains(text, banned) {
			t.Fatalf("seller report leaks %q:\n%s", banned, text)
		}
	}
	statusRaw, _ := os.ReadFile(cfg.statusPath())
	for _, banned := range []string{"alpha-token", "beta-token", "مشتری", "alpha-credential", "beta-credential", "alpha-code", "beta-code"} {
		if strings.Contains(string(statusRaw), banned) {
			t.Fatalf("status file leaks %q", banned)
		}
	}
	betaHBs := betaPanel.hbCount()

	// Disable alpha's tenant: beta keeps serving, listeners stay open.
	disabled := alphaConfig(2)
	disabled.Tenants[0].Enabled = boolPtr(false)
	alphaPanel.queueHB(map[string]any{"status": "ok", "enabled": true, "config_version": 2, "config": disabled})
	if err := agent.heartbeatPanelOnce(context.Background(), "alpha"); err != nil {
		t.Fatal(err)
	}
	assertProxied(t, cfg, "store.steampowered.com")
	assertNotProxied(t, cfg, "riotgames.com")
	if ts := tenantStatusByPanel(t, cfg, "alpha"); ts.Online {
		t.Fatalf("disabled alpha tenant online: %+v", ts)
	}
	if ts := tenantStatusByPanel(t, cfg, "beta"); !ts.Online {
		t.Fatalf("beta tenant offline after alpha disable: %+v", ts)
	}

	// Re-enable, then alpha's panel rejects the node: beta untouched.
	alphaPanel.queueHB(map[string]any{"status": "ok", "enabled": true, "config_version": 3, "config": alphaConfig(3)})
	if err := agent.heartbeatPanelOnce(context.Background(), "alpha"); err != nil {
		t.Fatal(err)
	}
	assertProxied(t, cfg, "riotgames.com")
	alphaPanel.queueHB(map[string]any{"status": "rejected"})
	if err := agent.heartbeatPanelOnce(context.Background(), "alpha"); err != nil {
		t.Fatal(err)
	}
	assertProxied(t, cfg, "store.steampowered.com")
	assertNotProxied(t, cfg, "riotgames.com")
	if ps := panelStatus(t, cfg, "alpha"); ps.State != "rejected" || ps.Serving {
		t.Fatalf("alpha panel status after reject = %+v", ps)
	}
	if ps := panelStatus(t, cfg, "beta"); ps.State != "serving" || !ps.Serving {
		t.Fatalf("beta panel status after alpha reject = %+v", ps)
	}

	// Alpha recovers on approval with a rotated credential.
	alphaPanel.queueHB(map[string]any{
		"status": "approved", "credential": "alpha-credential-2", "enabled": true, "config_version": 3,
	})
	if err := agent.heartbeatPanelOnce(context.Background(), "alpha"); err != nil {
		t.Fatal(err)
	}
	assertProxied(t, cfg, "riotgames.com")
	alphaCred, _ = os.ReadFile(filepath.Join(dir, "alpha-data", "node-credential.json"))
	if !strings.Contains(string(alphaCred), "alpha-credential-2") {
		t.Fatalf("alpha rotated credential not stored: %s", alphaCred)
	}

	// Expire alpha's tenant, then delete it entirely (empty tenants
	// array): beta keeps serving through both.
	expired := alphaConfig(4)
	expired.Tenants[0].ExpiresAt = FlexUnix(time.Now().Add(-time.Hour).Unix())
	alphaPanel.queueHB(map[string]any{"status": "ok", "enabled": true, "config_version": 4, "config": expired})
	if err := agent.heartbeatPanelOnce(context.Background(), "alpha"); err != nil {
		t.Fatal(err)
	}
	assertProxied(t, cfg, "store.steampowered.com")
	assertNotProxied(t, cfg, "riotgames.com")

	deleted := &RemoteConfig{ConfigVersion: 5, Enabled: boolPtr(true), Tenants: []RemoteTenant{}}
	alphaPanel.queueHB(map[string]any{"status": "ok", "enabled": true, "config_version": 5, "config": deleted})
	if err := agent.heartbeatPanelOnce(context.Background(), "alpha"); err != nil {
		t.Fatal(err)
	}
	assertProxied(t, cfg, "store.steampowered.com")
	if st, err := LoadStatus(cfg); err != nil || len(st.Tenants) != 1 || st.Tenants[0].Panel != "beta" || !st.Serving {
		t.Fatalf("status after alpha tenant deletion = %+v, %v", st, err)
	}
	alphaPanel.queueHB(map[string]any{"status": "ok", "enabled": true, "config_version": 5})
	if err := agent.heartbeatPanelOnce(context.Background(), "alpha"); err != nil {
		t.Fatal(err)
	}
	if len(alphaPanel.lastHB().req.Tenants) != 0 {
		t.Fatalf("alpha heartbeat after deletion reports tenants: %+v", alphaPanel.lastHB().req.Tenants)
	}
	if betaPanel.hbCount() != betaHBs {
		t.Fatal("alpha-only heartbeats reached beta panel")
	}

	// Restore alpha, then globally disable alpha's connection.
	alphaPanel.queueHB(map[string]any{"status": "ok", "enabled": true, "config_version": 6, "config": alphaConfig(6)})
	if err := agent.heartbeatPanelOnce(context.Background(), "alpha"); err != nil {
		t.Fatal(err)
	}
	assertProxied(t, cfg, "riotgames.com")
	alphaPanel.queueHB(map[string]any{"status": "disabled", "enabled": false})
	if err := agent.heartbeatPanelOnce(context.Background(), "alpha"); err != nil {
		t.Fatal(err)
	}
	assertProxied(t, cfg, "store.steampowered.com")
	assertNotProxied(t, cfg, "riotgames.com")
	if ps := panelStatus(t, cfg, "alpha"); ps.State != "disabled" {
		t.Fatalf("alpha panel status after global disable = %+v", ps)
	}

	// Restart the whole process: cached configs serve per panel,
	// alpha stays disabled, beta serves, nobody re-joins (the join
	// code files are long gone), ports bind once.
	agent.shutdown()
	agentOpen = false
	alphaPanel.queueHB(map[string]any{"status": "disabled", "enabled": false})
	alphaHBsBefore := alphaPanel.hbCount()
	ctx, cancel := context.WithCancel(context.Background())
	agent2 := NewAgent(cfg)
	runErr := make(chan error, 1)
	go func() { runErr <- agent2.Run(ctx, "") }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if alphaPanel.hbCount() > alphaHBsBefore && betaPanel.hbCount() > betaHBs {
			if resp, err := tryQueryDNS(cfg.DNSPort, "store.steampowered.com"); err == nil &&
				answerIP(resp) == "127.0.0.1" {
				break
			}
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("restarted gateway did not serve beta / heartbeat both panels")
		}
		time.Sleep(50 * time.Millisecond)
	}
	assertNotProxied(t, cfg, "riotgames.com")
	if alphaPanel.joinCount() != 1 || betaPanel.joinCount() != 1 {
		t.Fatalf("restart re-joined: alpha=%d beta=%d", alphaPanel.joinCount(), betaPanel.joinCount())
	}
	if ps := panelStatus(t, cfg, "alpha"); ps.State != "disabled" || ps.Serving {
		t.Fatalf("alpha panel status after restart = %+v", ps)
	}
	if ps := panelStatus(t, cfg, "beta"); ps.State != "serving" || !ps.Serving {
		t.Fatalf("beta panel status after restart = %+v", ps)
	}
	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
}

func tryQueryDNS(port int, name string) (*dns.Msg, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), dns.TypeA)
	client := &dns.Client{Net: "tcp", Timeout: 2 * time.Second}
	resp, _, err := client.Exchange(msg, fmt.Sprintf("127.0.0.1:%d", port))
	return resp, err
}

// A failed join on one panel keeps its code file for retry and never
// blocks the other panel from joining and serving.
func TestMultiPanelJoinFailureIsolation(t *testing.T) {
	alphaPanel := &fakePanel{
		joinHTTP: http.StatusForbidden,
		joinResp: map[string]any{"status": "rejected", "error": "bad join code"},
	}
	betaPanel := &fakePanel{joinResp: map[string]any{
		"status": "joined", "node_id": "beta-node", "credential": "beta-credential",
		"config": betaConfig(1),
	}}
	alphaSrv := httptest.NewServer(alphaPanel.handler())
	defer alphaSrv.Close()
	betaSrv := httptest.NewServer(betaPanel.handler())
	defer betaSrv.Close()

	cfg, dir := multiPanelLabConfig(t, alphaSrv.URL, betaSrv.URL)
	agent := NewAgent(cfg)
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()

	if err := agent.joinAll(context.Background()); err != nil {
		t.Fatalf("joinAll with one bad panel = %v, want beta to proceed", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "alpha.join")); err != nil {
		t.Fatal("failed join deleted alpha code file:", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "beta.join")); !os.IsNotExist(err) {
		t.Fatal("successful join kept beta code file")
	}
	agent.mu.Lock()
	agent.reconcileLocked()
	serving := agent.serving
	agent.mu.Unlock()
	if !serving {
		t.Fatal("beta not serving while alpha join failed")
	}
	assertProxied(t, cfg, "store.steampowered.com")
	assertNotProxied(t, cfg, "riotgames.com")
	if ps := panelStatus(t, cfg, "alpha"); ps.State != "error" {
		t.Fatalf("alpha panel status after failed join = %+v", ps)
	}

	// Operator fixes alpha's code on the panel side; the same file
	// retries with the same instance_id and then is deleted. Beta
	// does not re-join.
	alphaPanel.mu.Lock()
	alphaPanel.joinHTTP = 0
	alphaPanel.joinResp = map[string]any{
		"status": "joined", "node_id": "alpha-node", "credential": "alpha-credential",
		"config": alphaConfig(1),
	}
	alphaPanel.mu.Unlock()
	if err := agent.joinAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if alphaPanel.joinCount() != 2 || betaPanel.joinCount() != 1 {
		t.Fatalf("join counts alpha=%d beta=%d", alphaPanel.joinCount(), betaPanel.joinCount())
	}
	alphaPanel.mu.Lock()
	first, second := alphaPanel.joins[0].req, alphaPanel.joins[1].req
	alphaPanel.mu.Unlock()
	if first.InstanceID != second.InstanceID || second.JoinCode != "alpha-code" {
		t.Fatalf("alpha join retry = %+v then %+v", first, second)
	}
	if _, err := os.Stat(filepath.Join(dir, "alpha.join")); !os.IsNotExist(err) {
		t.Fatal("alpha code file kept after successful retry")
	}
	assertProxied(t, cfg, "riotgames.com")
	assertProxied(t, cfg, "store.steampowered.com")
}

// Panels config contract: resolution, defaults, isolation validation,
// and the legacy single-panel shape staying exactly as it was.
func TestMultiPanelConfigValidationAndLegacy(t *testing.T) {
	t.Setenv("RMD_PANEL_URL", "https://env-panel.example.com")
	cfg, err := LoadInstanceConfig(writeInstanceConfig(t, map[string]any{
		"bind_ip": "203.0.113.10",
		"panels": []map[string]any{
			{"name": "alpha", "panel_url": "https://panel-a.example.com/", "join_code_file": "alpha.join"},
			{"name": "beta", "panel_url": "https://panel-b.example.com", "data_dir": "beta-data"},
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != ModeGateway {
		t.Fatalf("panels default mode = %s, want gateway", cfg.Mode)
	}
	// The env override must not redirect either customer to one panel.
	if cfg.Panels[0].PanelURL != "https://panel-a.example.com" ||
		cfg.Panels[1].PanelURL != "https://panel-b.example.com" {
		t.Fatalf("panel urls = %+v", cfg.Panels)
	}
	if cfg.Panels[0].DataDir != filepath.Join(cfg.DataDir, "panels", "alpha") {
		t.Fatalf("alpha default data_dir = %q", cfg.Panels[0].DataDir)
	}
	if !strings.HasSuffix(cfg.Panels[0].JoinCodeFile, "alpha.join") ||
		!filepath.IsAbs(cfg.Panels[0].JoinCodeFile) ||
		!strings.HasSuffix(cfg.Panels[1].DataDir, "beta-data") {
		t.Fatalf("panel relative paths not resolved: %+v", cfg.Panels)
	}

	// Legacy shape: env still overrides panel_url, no panels.
	legacy, err := LoadInstanceConfig(writeInstanceConfig(t, map[string]any{
		"bind_ip": "203.0.113.10", "panel_url": "https://panel.example.com",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if legacy.PanelURL != "https://env-panel.example.com" || legacy.MultiPanel() ||
		legacy.Mode != ModeDedicated {
		t.Fatalf("legacy config = panel_url %q mode %s panels %v", legacy.PanelURL, legacy.Mode, legacy.Panels)
	}

	bad := []struct {
		name   string
		panels []map[string]any
		want   string
	}{
		{"duplicate name", []map[string]any{
			{"name": "alpha", "panel_url": "https://a.example.com"},
			{"name": "alpha", "panel_url": "https://b.example.com"},
		}, "duplicate panel name"},
		{"shared data_dir", []map[string]any{
			{"name": "alpha", "panel_url": "https://a.example.com", "data_dir": "shared"},
			{"name": "beta", "panel_url": "https://b.example.com", "data_dir": "./shared"},
		}, "share data_dir"},
		{"shared join file", []map[string]any{
			{"name": "alpha", "panel_url": "https://a.example.com", "join_code_file": "code.join"},
			{"name": "beta", "panel_url": "https://b.example.com", "join_code_file": "code.join"},
		}, "share join_code_file"},
		{"missing panel_url", []map[string]any{
			{"name": "alpha"},
		}, "panel_url"},
		{"bad name", []map[string]any{
			{"name": "../alpha", "panel_url": "https://a.example.com"},
		}, "name"},
		{"plain http panel", []map[string]any{
			{"name": "alpha", "panel_url": "http://a.example.com"},
		}, "https"},
	}
	for _, tc := range bad {
		_, err := LoadInstanceConfig(writeInstanceConfig(t, map[string]any{
			"bind_ip": "203.0.113.10", "panels": tc.panels,
		}))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: error = %v, want containing %q", tc.name, err, tc.want)
		}
	}
}

// The legacy single-panel -join-code-file is deleted after a
// successful join too, and kept when the join fails.
func TestLegacyJoinCodeFileDeletedAfterJoin(t *testing.T) {
	central := &fakeCentral{joinResp: map[string]any{
		"status": "joined", "node_id": "gw-1", "credential": "gw-credential",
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
	codeFile := filepath.Join(t.TempDir(), "join.code")
	if err := os.WriteFile(codeFile, []byte("legacy-code\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agent.legacyJoinCodeFile = codeFile
	if err := agent.joinIfNeeded(context.Background(), "legacy-code"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(codeFile); !os.IsNotExist(err) {
		t.Fatal("legacy join code file kept after successful join")
	}
}
