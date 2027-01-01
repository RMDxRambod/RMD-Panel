package nodeagent

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Round 83: the portal register response echoes the
// canonical bound IP, not the raw pasted form
// ("127.0.0.9:53", "[127.0.0.10]").
func TestRound83PortalBoundIPCanonical(t *testing.T) {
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
			ID: "c1", Name: "Sub", AllowedIPs: []string{"127.0.0.2"},
			ProfilePlan: "gaming", Token: "sub-token",
			RegisterSecret: "reg-secret", MaxClients: 4,
		}},
	}}}
	if err := agent.applyRemoteConfig(conf, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ in, want string }{
		{"127.0.0.9:53", "127.0.0.9"},
		{"[127.0.0.10]", "127.0.0.10"},
	} {
		payload := fmt.Sprintf(`{"secret":"reg-secret","ip":%q}`, tc.in)
		body := rawHTTP(t, cfg.HTTPPort, fmt.Sprintf(
			"POST /ip/sub-token HTTP/1.1\r\nHost: node.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			len(payload), payload))
		if !strings.Contains(body, `"success":true`) ||
			!strings.Contains(body, `"bound_ip":"`+tc.want+`"`) {
			t.Fatalf("register %q response = %s", tc.in, body)
		}
		time.Sleep(1100 * time.Millisecond) // portal attempt cooldown
	}
}
