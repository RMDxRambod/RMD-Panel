package nodeagent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/service"
)

// The node portal used a 1s per-IP cooldown on every attempt — and on
// the DoH listener the handler (and its cooldown map) was rebuilt per
// request, so it limited nothing there. It is now the same
// failure-based tracker as the panel portal, held on the Agent.
func TestNodePortalFailureRateLimit(t *testing.T) {
	cfg := labConfig(t, map[string]any{"mode": "dedicated", "domain": "node.example.com"})
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	agent.cred = &Credential{NodeID: "ded-1", Credential: "final", Approved: true}
	conf := &RemoteConfig{ConfigVersion: 1, Enabled: boolPtr(true), Tenants: []RemoteTenant{{
		TenantID: "t1", Enabled: boolPtr(true), Domain: "node.example.com",
		AllowedPlans: []string{"gaming"},
		Clients: []RemoteClient{{
			ID: "c1", Name: "Sub", AllowedIPs: []string{"127.0.0.2"}, ProfilePlan: "gaming",
			Token: "sub-token", RegisterSecret: "reg-secret", Enabled: boolPtr(true),
		}},
	}}}
	if err := agent.applyRemoteConfig(conf, true); err != nil {
		t.Fatal(err)
	}

	call := func(method, path, body, remoteAddr string) *httptest.ResponseRecorder {
		t.Helper()
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(method, path, strings.NewReader(body))
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		req.RemoteAddr = remoteAddr
		// A fresh handler per call, exactly like the DoH listener: the
		// limiter must survive it because it lives on the Agent.
		w := httptest.NewRecorder()
		agent.portal().ServeHTTP(w, req)
		return w
	}
	good := `{"secret":"reg-secret","ip":"198.51.100.9"}`
	bad := `{"secret":"wrong","ip":"198.51.100.9"}`

	// Successes spend no budget (the old cooldown throttled these).
	for i := 0; i < service.PortalMaxFailuresPerToken+5; i++ {
		if w := call(http.MethodPost, "/ip/sub-token", good, "203.0.113.8:5555"); w.Code != http.StatusOK {
			t.Fatalf("good register %d = %d %s", i, w.Code, w.Body.String())
		}
	}

	for i := 0; i < service.PortalMaxFailuresPerToken; i++ {
		if w := call(http.MethodPost, "/ip/sub-token", bad, "203.0.113.7:5555"); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong secret %d = %d, want 401", i, w.Code)
		}
	}
	w := call(http.MethodPost, "/ip/sub-token", good, "203.0.113.7:5555")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt past cap = %d %s, want 429", w.Code, w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Error("429 without Retry-After")
	}
	if w := call(http.MethodPost, "/ip/sub-token", good, "203.0.113.9:5555"); w.Code != http.StatusOK {
		t.Fatalf("good register from other IP = %d %s", w.Code, w.Body.String())
	}

	// IPv6 rotation inside one /64 shares one bucket.
	for i := 0; i < service.PortalMaxFailuresPerToken; i++ {
		addr := fmt.Sprintf("[2001:db8:1:2::%x]:5555", i+1)
		if w := call(http.MethodPost, "/ip/sub-token", bad, addr); w.Code != http.StatusUnauthorized {
			t.Fatalf("v6 wrong secret %d = %d, want 401", i, w.Code)
		}
	}
	if w := call(http.MethodPost, "/ip/sub-token", good, "[2001:db8:1:2:ffff::1]:5555"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("same /64 past cap = %d, want 429", w.Code)
	}

	// Unknown-token reads count as failures; the valid link from the
	// same address still works (different token bucket, source budget
	// not spent).
	for i := 0; i < service.PortalMaxFailuresPerToken; i++ {
		if w := call(http.MethodGet, "/api/sub/guessed", "", "203.0.113.20:5555"); w.Code != http.StatusNotFound {
			t.Fatalf("guessed read %d = %d, want 404", i, w.Code)
		}
	}
	if w := call(http.MethodGet, "/api/sub/guessed", "", "203.0.113.20:5555"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("guessed read past cap = %d, want 429", w.Code)
	}
	if w := call(http.MethodGet, "/api/sub/sub-token", "", "203.0.113.20:5555"); w.Code != http.StatusOK {
		t.Fatalf("valid read = %d %s", w.Code, w.Body.String())
	}
}
