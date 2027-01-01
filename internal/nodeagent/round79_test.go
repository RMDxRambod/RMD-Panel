package nodeagent

import (
	"testing"

	"whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/core/matcher"
)

// Round 79: a tenant handler replacement (pool swap) keeps
// the panel-confirmed public IP, the bound relay ports and
// the configured rate instead of resurrecting config values;
// the tenant's newest bound set still wins over inheritance.
func TestRound79NewHandlerInheritsRuntime(t *testing.T) {
	tenant := &tenantRuntime{cfg: &InstanceConfig{
		PublicIP: "192.0.2.1", // stale config value
	}}
	prev := dns.NewHandler(nil, nil, matcher.NewMatcher(), nil,
		nil, "198.51.100.7")
	prev.SetRelayPorts([]int{443, 8443})
	prev.SetRateLimit(50)

	next := tenant.newHandler(matcher.NewMatcher(), nil, 50, prev)
	if got := next.PublicIP(); got != "198.51.100.7" {
		t.Fatalf("public IP = %q, want confirmed 198.51.100.7", got)
	}
	if got := next.RelayPorts(); len(got) != 2 || got[1] != 8443 {
		t.Fatalf("relay ports = %v, want inherited [443 8443]", got)
	}
	if next.RateLimitQPS() != 50 {
		t.Fatalf("rate limit = %d, want 50", next.RateLimitQPS())
	}

	// Newest bound set on the tenant overrides inheritance.
	tenant.boundRelayPorts.Store(&boundPortsBox{ports: []int{443}})
	rebound := tenant.newHandler(matcher.NewMatcher(), nil, 50, prev)
	if got := rebound.RelayPorts(); len(got) != 1 || got[0] != 443 {
		t.Fatalf("relay ports = %v, want newest bound [443]", got)
	}
	if rebound.PublicIP() != "198.51.100.7" {
		t.Fatalf("public IP = %q after rebound", rebound.PublicIP())
	}
}
