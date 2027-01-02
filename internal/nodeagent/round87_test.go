package nodeagent

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/upstream"
)

// Round 87 (5): a shared/CGNAT address registered under
// two tenants, where the presented name is plain direct
// for both but its CNAME chain lands on a name only one
// tenant proxies. Routing judged only the presented name,
// found nobody strong, and served the first candidate
// with quota -- the wrong tenant's rules and quota. The
// chain now disambiguates; when both tenants would
// proxy/block (on the name or through the chain), the
// first holder still serves, as before.
func TestRound87RouteChainDisambiguatesSharedIP(t *testing.T) {
	// Fake upstream: cdn.example.net CNAMEs to a proxied
	// Steam name; everything else answers a public A.
	// TCP only, like the other pool tests (UDP loopback
	// may be blocked; the pool falls back to TCP).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(
		func(w dns.ResponseWriter, req *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(req)
			qname := req.Question[0].Name
			if qname == "cdn.example.net." {
				rr, _ := dns.NewRR("cdn.example.net. 300 IN CNAME store.steampowered.com.")
				m.Answer = append(m.Answer, rr)
			} else {
				rr, _ := dns.NewRR(qname + " 300 IN A 203.0.113.9")
				m.Answer = append(m.Answer, rr)
			}
			_ = w.WriteMsg(m)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	cfg := labConfig(t, nil)
	shared := upstream.NewUpstreamPool([]string{ln.Addr().String()},
		2*time.Second, false, "")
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
	const sharedIP = "203.0.113.77"
	client := func(id string) []RemoteClient {
		return []RemoteClient{{
			ID: id, AllowedIPs: []string{sharedIP},
			ProfilePlan: "gaming", Enabled: boolPtr(true),
		}}
	}
	// Alpha sends the Steam zone direct; beta proxies it.
	// The presented name is plain direct for both.
	alpha := mk(RemoteTenant{
		TenantID: "alpha", AllowedPlans: []string{"gaming"},
		CustomDirect: []string{"steampowered.com"},
		Clients:      client("a1"),
	})
	beta := mk(RemoteTenant{
		TenantID: "beta", AllowedPlans: []string{"gaming"},
		Clients: client("b1"),
	})
	table := &routingTable{
		tenants:  map[string]*tenantRuntime{"alpha": alpha, "beta": beta},
		order:    []string{"alpha", "beta"},
		byIP:     map[string][]string{sharedIP: {"alpha", "beta"}},
		orderPos: map[string]int{"alpha": 0, "beta": 1},
	}

	// Chain-only proxy verdict: beta, not first-with-quota alpha.
	tn, _, outcome := table.route(sharedIP, "cdn.example.net")
	if outcome != routeOK || tn != beta {
		t.Fatalf("chain route = %v outcome %v, want beta (only tenant proxying the chain target)", tn, outcome)
	}

	// Both proxy the presented name itself: first holder
	// serves, exactly as before.
	tn, _, outcome = table.route(sharedIP, "store.steampowered.com")
	if outcome != routeOK || tn != beta {
		// Alpha has steampowered.com custom-direct, so
		// only beta is strong on the name too.
		t.Fatalf("name route = %v outcome %v, want beta", tn, outcome)
	}

	// Plain direct name with no chain anywhere: first
	// candidate with quota serves (both would answer the
	// same direct result).
	tn, _, outcome = table.route(sharedIP, "plain.example.org")
	if outcome != routeOK || tn != alpha {
		t.Fatalf("plain direct route = %v outcome %v, want alpha (first with quota)", tn, outcome)
	}
}

// Both tenants strong through the chain: the first holder
// with quota serves -- the round-67 shared-address rule
// is preserved, chain or no chain.
func TestRound87RouteChainBothStrongFirstServes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(
		func(w dns.ResponseWriter, req *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(req)
			if req.Question[0].Name == "cdn.example.net." {
				rr, _ := dns.NewRR("cdn.example.net. 300 IN CNAME store.steampowered.com.")
				m.Answer = append(m.Answer, rr)
			} else {
				rr, _ := dns.NewRR(req.Question[0].Name + " 300 IN A 203.0.113.9")
				m.Answer = append(m.Answer, rr)
			}
			_ = w.WriteMsg(m)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	cfg := labConfig(t, nil)
	shared := upstream.NewUpstreamPool([]string{ln.Addr().String()},
		2*time.Second, false, "")
	mk := func(id string) *tenantRuntime {
		remote := RemoteTenant{
			TenantID: id, AllowedPlans: []string{"gaming"},
			Clients: []RemoteClient{{
				ID: id + "1", AllowedIPs: []string{"203.0.113.78"},
				ProfilePlan: "gaming", Enabled: boolPtr(true),
			}},
		}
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
	alpha, beta := mk("alpha"), mk("beta")
	table := &routingTable{
		tenants:  map[string]*tenantRuntime{"alpha": alpha, "beta": beta},
		order:    []string{"alpha", "beta"},
		byIP:     map[string][]string{"203.0.113.78": {"alpha", "beta"}},
		orderPos: map[string]int{"alpha": 0, "beta": 1},
	}
	tn, _, outcome := table.route("203.0.113.78", "cdn.example.net")
	if outcome != routeOK || tn != alpha {
		t.Fatalf("both-chain-strong route = %v outcome %v, want alpha (first holder serves)", tn, outcome)
	}
	// Both strong on the name itself: first serves too.
	tn, _, outcome = table.route("203.0.113.78", "store.steampowered.com")
	if outcome != routeOK || tn != alpha {
		t.Fatalf("both-name-strong route = %v outcome %v, want alpha", tn, outcome)
	}
}
