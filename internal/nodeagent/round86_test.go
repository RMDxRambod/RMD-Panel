package nodeagent

import (
	"strings"
	"testing"

	"whiteprivatedns/internal/core/matcher"
)

// Round 86 (1): registered CIDRs are capped node-side at the
// panel's /24 (v4) and /64 (v6), and private/loopback/
// link-local/CGNAT/reserved entries are dropped with a
// warning instead of authorising an open resolver.
func TestRound86RegisteredIPsPanelPolicyNodeSide(t *testing.T) {
	var warnings []string
	got := normalizeRegisteredUserIPs("t1", []string{
		"0.0.0.0/0",        // open resolver: dropped
		"8.8.0.0/16",       // broader than /24: dropped
		"8.8.8.0/24",       // at the cap: kept
		"8.8.4.4",          // bare public: kept
		"100.64.1.2",       // CGNAT bare: panel rejects, node too
		"100.64.0.0/24",    // CGNAT range: dropped
		"10.0.0.5",         // private
		"127.0.0.1",        // loopback
		"169.254.1.1",      // link-local
		"240.0.0.1",        // reserved
		"2001:4860::/32",   // broader than /64: dropped
		"2001:4860:1::/64", // at the cap: kept
		"fe80::1",          // link-local v6
		"::1",              // loopback v6
	}, &warnings)
	want := []string{"8.8.8.0/24", "8.8.4.4", "2001:4860:1::/64"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("normalized = %v, want %v", got, want)
	}
	if len(warnings) != 11 {
		t.Fatalf("warnings = %d (%v), want one per dropped entry", len(warnings), warnings)
	}
}

// Round 86 (4): the CNAME chain is walked in order and the
// first decisive verdict wins — a blocked/forced-direct hop
// before the first proxied hop vetoes; a proxied hop first
// admits.
func TestRound86ChainFirstDecisiveVerdictWins(t *testing.T) {
	proxied := map[string]bool{"proxy.example.net": true}
	vetoed := map[string]bool{
		"blocked.example.net": true,
		"forced.example.net":  true,
		"plain.example.net":   false,
	}
	match := func(n string) bool { return proxied[n] }
	veto := func(n string) bool { return vetoed[n] }

	cases := []struct {
		host  string
		chain []string
		want  bool
	}{
		{"plain.example.net", []string{"blocked.example.net", "proxy.example.net"}, false},
		{"plain.example.net", []string{"forced.example.net", "proxy.example.net"}, false},
		{"plain.example.net", []string{"proxy.example.net", "blocked.example.net"}, true},
		{"blocked.example.net", []string{"proxy.example.net"}, false},
		{"plain.example.net", []string{"other.example.net", "proxy.example.net"}, true},
		{"plain.example.net", []string{"other.example.net"}, false},
	}
	for _, tc := range cases {
		pool := fakeChainLookup{chain: tc.chain}
		if got := chainProxied(match, veto, pool, tc.host, false); got != tc.want {
			t.Errorf("chainProxied(%s via %v) = %v, want %v", tc.host, tc.chain, got, tc.want)
		}
		// Revalidation: a decisive veto still severs.
		if got := chainProxied(match, veto, pool, tc.host, true); got != tc.want {
			t.Errorf("revalidate chainProxied(%s via %v) = %v, want %v", tc.host, tc.chain, got, tc.want)
		}
	}
	// Block is a veto verdict in its own right.
	if !relayAdmissionVeto(matcher.ActionBlock, "custom") {
		t.Fatal("ActionBlock must veto relay admission")
	}
}

// Round 86 (5): changing only default_tenant_id at the same
// config_version applies instead of hashing as a re-send.
func TestRound86DefaultTenantOnlyChangeApplies(t *testing.T) {
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	agent.cred = &Credential{NodeID: "gw-1", Credential: "final", Approved: true}

	conf := gatewayConfigV1()
	conf.DefaultTenantID = "gaming-tenant"
	if err := agent.applyRemoteConfig(conf, true); err != nil {
		t.Fatal(err)
	}
	tn, _, outcome := agent.table.Load().route("203.0.113.99", "example.com")
	if outcome != routeOK || tn == nil || !strings.HasSuffix(tn.id, "gaming-tenant") {
		t.Fatalf("unknown source routed to %v (%v), want gaming-tenant", tn, outcome)
	}

	conf2 := gatewayConfigV1() // same version, same tenants
	conf2.DefaultTenantID = "legacy-tenant"
	if err := agent.applyRemoteConfig(conf2, true); err != nil {
		t.Fatal(err)
	}
	tn, _, outcome = agent.table.Load().route("203.0.113.99", "example.com")
	if outcome != routeOK || tn == nil || !strings.HasSuffix(tn.id, "legacy-tenant") {
		t.Fatalf("after default-only change unknown source routed to %v (%v), want legacy-tenant", tn, outcome)
	}
}

// Round 86 (6): an unknown-source flood drains only the
// unknown bucket; registered sources keep their reserved
// budget.
func TestRound86PreRouteTwoTierBudget(t *testing.T) {
	oldQPS, oldBurst := preRouteQPS, preRouteBurst
	oldUQPS, oldUBurst := preRouteUnknownQPS, preRouteUnknownBurst
	preRouteQPS, preRouteBurst = 0, 4
	preRouteUnknownQPS, preRouteUnknownBurst = 0, 2
	defer func() {
		preRouteQPS, preRouteBurst = oldQPS, oldBurst
		preRouteUnknownQPS, preRouteUnknownBurst = oldUQPS, oldUBurst
	}()

	agent := &Agent{}
	agent.table.Store(&routingTable{
		byIP: map[string][]string{"203.0.113.7": {"t1"}},
	})
	// Drain the unknown bucket.
	if !agent.allowPreRouteFor("198.51.100.9") || !agent.allowPreRouteFor("198.51.100.9") {
		t.Fatal("unknown burst must pass")
	}
	if agent.allowPreRouteFor("198.51.100.9") {
		t.Fatal("unknown source passed its drained bucket")
	}
	// Registered source is unaffected by the unknown flood.
	for i := 0; i < 4; i++ {
		if !agent.allowPreRouteFor("203.0.113.7") {
			t.Fatalf("registered query %d dropped by unknown flood", i+1)
		}
	}
	if agent.allowPreRouteFor("203.0.113.7") {
		t.Fatal("registered bucket is unbounded")
	}
}
