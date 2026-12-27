package nodeagent

import (
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/core/upstream"
)

// Node-level registered IPs/CIDRs authorize matching sources for
// their own tenant only, and never override a real subscriber
// account for the same address in another tenant.
func TestRegisteredUserIPsAuthorizeOwnTenantOnly(t *testing.T) {
	// Normalize: canonical CIDR, dedupe, invalid dropped.
	rc := &RemoteConfig{ConfigVersion: 1, Tenants: []RemoteTenant{{
		TenantID: "alpha", AllowedPlans: []string{"gaming"},
		RegisteredUserIPs: []string{"198.51.100.10/24", "198.51.100.0/24", "203.0.113.7", "bogus", "2001:db8::1"},
	}}}
	norm, err := rc.normalize("alpha", ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	got := norm.tenants[0].RegisteredUserIPs
	want := []string{"198.51.100.0/24", "203.0.113.7", "2001:db8::1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("normalized registered ips = %v, want %v", got, want)
	}
	if len(norm.warnings) == 0 {
		t.Fatal("invalid registered ip must warn")
	}

	cfg := labConfig(t, nil)
	shared := upstream.NewUpstreamPool([]string{"9.9.9.9:53"}, time.Second, true, "")
	mk := func(remote RemoteTenant) *tenantRuntime {
		tn, err := newTenantRuntime(cfg, shared, remote)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tn.close)
		if err := tn.applyRemote(shared, remote); err != nil {
			t.Fatal(err)
		}
		return tn
	}
	alpha := mk(RemoteTenant{
		TenantID: "alpha", AllowedPlans: []string{"gaming"},
		RegisteredUserIPs: []string{"198.51.100.0/24", "203.0.113.7"},
	})
	beta := mk(RemoteTenant{
		TenantID: "beta", AllowedPlans: []string{"gaming"},
		Clients: []RemoteClient{{
			ID: "b1", AllowedIPs: []string{"198.51.100.9"},
			ProfilePlan: "gaming", Enabled: boolPtr(true),
		}},
	})
	gamma := mk(RemoteTenant{
		TenantID: "gamma", AllowedPlans: []string{"gaming"}, Enabled: boolPtr(false),
		RegisteredUserIPs: []string{"192.0.2.0/24"},
	})
	table := &routingTable{
		tenants:       map[string]*tenantRuntime{"alpha": alpha, "beta": beta, "gamma": gamma},
		order:         []string{"alpha", "beta", "gamma"},
		byIP:          map[string][]string{"198.51.100.9": {"beta"}},
		registeredIDs: []string{"alpha", "gamma"},
		orderPos:      map[string]int{"alpha": 0, "beta": 1, "gamma": 2},
	}

	// CIDR member with no subscriber anywhere -> alpha.
	tn, _, outcome := table.route("198.51.100.55", "example.com")
	if outcome != routeOK || tn != alpha {
		t.Fatalf("CIDR route = %v %v, want alpha ok", tn, outcome)
	}
	// Bare IP -> alpha.
	if tn, _, outcome := table.route("203.0.113.7", "example.com"); outcome != routeOK || tn != alpha {
		t.Fatalf("bare IP route = %v %v, want alpha ok", tn, outcome)
	}
	// Address inside alpha's CIDR but a real subscriber of beta:
	// subscriber routing is untouched.
	if tn, _, outcome := table.route("198.51.100.9", "example.com"); outcome != routeOK || tn != beta {
		t.Fatalf("subscriber route = %v %v, want beta ok", tn, outcome)
	}
	// Outside every list -> unknown, no leak into alpha.
	if _, _, outcome := table.route("198.51.101.55", "example.com"); outcome != routeUnknown {
		t.Fatalf("outside route outcome = %v, want unknown", outcome)
	}
	// Disabled tenant's registered range refuses, never falls through.
	if _, _, outcome := table.route("192.0.2.9", "example.com"); outcome != routeDisabled {
		t.Fatalf("disabled route outcome = %v, want disabled", outcome)
	}

	// Handler/proxy access table: alpha authorizes its CIDR as a
	// synthetic gaming account; beta does not authorize it.
	c, ok := (tenantAccess{alpha}).IsIPAllowed("198.51.100.55")
	if !ok || c == nil || c.ProfilePlan != "gaming" ||
		!strings.HasPrefix(c.ID, registeredIPClientID) {
		t.Fatalf("alpha access = %+v %v", c, ok)
	}
	if _, ok := (tenantAccess{beta}).IsIPAllowed("198.51.100.55"); ok {
		t.Fatal("beta authorized alpha's registered CIDR")
	}
	if _, ok := (tenantAccess{gamma}).IsIPAllowed("192.0.2.9"); ok {
		t.Fatal("disabled tenant authorized its registered CIDR")
	}
	// Synthetic traffic never lands on a stored account.
	(tenantAccess{alpha}).AddTraffic(c.ID, 12345)
	if alpha.clients.PendingTraffic(c.ID) != 0 {
		t.Fatal("synthetic traffic was metered to a client ledger")
	}
}
