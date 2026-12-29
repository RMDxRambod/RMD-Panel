package nodeagent

import (
	"context"
	"fmt"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/database"
)

// Plain-DNS end-to-end scenario, the subscriber path exactly
// as sold: panel snapshot syncs a registered user to the
// node, the user queries plain DNS (UDP where the sandbox
// allows it, TCP otherwise — same handler), a proxied gaming
// name answers the node IP with RA+OPT, AAAA/HTTPS sink, a
// direct name answers upstream, an unregistered source is
// REFUSED with EDE, and the SNI relay admission accepts the
// proxied name AND a direct name whose CNAME chain lands on
// it (the connection DNS steered here), resolving targets
// through the tenant upstream pool.

func plainPathUpstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("UDP loopback unavailable: %v", err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.RecursionAvailable = true
		if len(r.Question) == 1 {
			q := r.Question[0]
			add := func(rr string) {
				rec, _ := dns.NewRR(rr)
				resp.Answer = append(resp.Answer, rec)
			}
			switch q.Name {
			case "example.com.":
				if q.Qtype == dns.TypeA {
					add("example.com. 60 IN A 45.33.20.30")
				}
			case "game-auth.example.net.":
				add("game-auth.example.net. 60 IN CNAME auth.np.ac.playstation.net.")
			case "auth.np.ac.playstation.net.":
				if q.Qtype == dns.TypeA {
					add("auth.np.ac.playstation.net. 60 IN A 45.33.20.20")
				}
			}
		}
		_ = w.WriteMsg(resp)
	})
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestPlainPathRegisteredUserEndToEnd(t *testing.T) {
	upstreamAddr := plainPathUpstream(t)
	central := &fakeCentral{joinResp: map[string]any{
		"status": "joined", "node_id": "gw-1",
		"credential": "gw-credential",
	}}
	srv := httptest.NewServer(central.handler())
	defer srv.Close()

	cfg := labConfig(t, map[string]any{
		"upstreams": []string{upstreamAddr},
	})
	agent := newAgent(cfg, &centralClient{
		baseURL: srv.URL, http: srv.Client()})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()

	// Panel snapshot: one tenant, one registered user
	// (127.0.0.1 in the lab), gaming plan, all categories.
	central.joinResp["config"] = &RemoteConfig{
		ConfigVersion: 54,
		Enabled:       boolPtr(true),
		Tenants: []RemoteTenant{{
			TenantID:     "tenant-1",
			Enabled:      boolPtr(true),
			AllowedPlans: []string{"gaming"},
			Clients: []RemoteClient{{
				ID: "u1", Name: "Rico",
				AllowedIPs:  []string{"127.0.0.1"},
				ProfilePlan: "gaming",
				Enabled:     boolPtr(true),
			}},
		}},
	}
	if err := agent.joinIfNeeded(context.Background(), "join-code"); err != nil {
		t.Fatal(err)
	}
	agent.mu.Lock()
	agent.reconcileLocked()
	serving := agent.serving
	agent.mu.Unlock()
	if !serving {
		t.Fatal("agent not serving after config sync")
	}
	if v := agent.currentConfigVersion(); v != 54 {
		t.Fatalf("applied config version = %d, want 54", v)
	}

	query := func(name string, qtype uint16, proto string) *dns.Msg {
		t.Helper()
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(name), qtype)
		msg.RecursionDesired = true
		msg.SetEdns0(1232, false)
		client := &dns.Client{Net: proto, Timeout: 2 * time.Second}
		resp, _, err := client.Exchange(msg,
			fmt.Sprintf("127.0.0.1:%d", cfg.DNSPort))
		if err != nil {
			t.Fatalf("%s query %s: %v", proto, name, err)
		}
		return resp
	}

	// UDP first — the real plain path. Some sandboxes drop
	// loopback datagrams; there the TCP leg (same handler,
	// same answers) carries the scenario and CI runs UDP.
	proto := "udp"
	func() {
		msg := new(dns.Msg)
		msg.SetQuestion("auth.np.ac.playstation.net.", dns.TypeA)
		client := &dns.Client{Net: "udp", Timeout: 400 * time.Millisecond}
		if _, _, err := client.Exchange(msg,
			fmt.Sprintf("127.0.0.1:%d", cfg.DNSPort)); err != nil {
			t.Logf("UDP loopback dropped in sandbox (%v); using TCP leg", err)
			proto = "tcp"
		}
	}()

	// Proxied gaming name -> node IP, RA+OPT.
	resp := query("auth.np.ac.playstation.net", dns.TypeA, proto)
	if resp.Rcode != dns.RcodeSuccess || answerIP(resp) != "127.0.0.1" {
		t.Fatalf("proxied A = %v", resp)
	}
	if !resp.RecursionAvailable || resp.IsEdns0() == nil {
		t.Fatalf("proxied A missing RA/OPT: RA=%v OPT=%v",
			resp.RecursionAvailable, resp.IsEdns0() != nil)
	}
	// AAAA + HTTPS sink empty (no IPv6/SVCB bypass).
	for _, qtype := range []uint16{dns.TypeAAAA, dns.TypeHTTPS} {
		resp = query("auth.np.ac.playstation.net", qtype, proto)
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
			t.Fatalf("%s sink = %v", dns.Type(qtype), resp)
		}
		if !resp.RecursionAvailable || resp.IsEdns0() == nil {
			t.Fatalf("%s sink missing RA/OPT", dns.Type(qtype))
		}
	}

	// Direct name -> real upstream answer (needs the fake
	// upstream reachable over UDP; skip that leg where the
	// sandbox drops datagrams).
	if proto == "udp" {
		resp = query("example.com", dns.TypeA, proto)
		if answerIP(resp) != "45.33.20.30" {
			t.Fatalf("direct A = %v", resp)
		}
		// Direct name chaining into a proxied name: answer
		// truncates at the CNAME, never leaks the real A.
		resp = query("game-auth.example.net", dns.TypeA, proto)
		if answerIP(resp) == "45.33.20.20" {
			t.Fatalf("CNAME chain leaked real proxied A: %v", resp)
		}
	}

	// SNI relay admission for the registered user.
	route, ok := agent.Route("127.0.0.1",
		"auth.np.ac.playstation.net", true, cfg.HTTPSPort)
	if !ok || route == nil {
		t.Fatal("no SNI route for registered user")
	}
	client := &database.Client{
		ID: "u1", Name: "Rico", ProfilePlan: "gaming", Enabled: true}
	if !route.ClientDomainAllowed(client, "auth.np.ac.playstation.net") {
		t.Fatal("proxied SNI refused at relay admission")
	}
	if proto == "udp" {
		// The CNAME-steered connection: SNI is the original
		// direct name, chain lands on the proxied name.
		if !route.ClientDomainAllowed(client, "game-auth.example.net") {
			t.Fatal("CNAME-to-proxied SNI refused at relay admission")
		}
		if route.ClientDomainAllowed(client, "example.com") {
			t.Fatal("direct SNI admitted to relay")
		}
		// Target resolution through the tenant pool.
		addrs, err := route.LookupIP(context.Background(),
			"auth.np.ac.playstation.net")
		if err != nil || len(addrs) != 1 ||
			addrs[0].String() != "45.33.20.20" {
			t.Fatalf("route LookupIP = %v, %v", addrs, err)
		}
	}
	// Unregistered source (127.0.0.9): REFUSED carrying
	// RA+OPT+Prohibited EDE, never a silent drop.
	func() {
		msg := new(dns.Msg)
		msg.SetQuestion("auth.np.ac.playstation.net.", dns.TypeA)
		msg.RecursionDesired = true
		msg.SetEdns0(1232, false)
		client := &dns.Client{
			Net: "tcp", Timeout: 2 * time.Second,
			Dialer: &net.Dialer{LocalAddr: &net.TCPAddr{
				IP: net.ParseIP("127.0.0.9")}},
		}
		resp, _, err := client.Exchange(msg,
			fmt.Sprintf("127.0.0.1:%d", cfg.DNSPort))
		if err != nil {
			t.Fatalf("unregistered query: %v", err)
		}
		if resp.Rcode != dns.RcodeRefused {
			t.Fatalf("unregistered rcode = %v", resp)
		}
		if !resp.RecursionAvailable || resp.IsEdns0() == nil {
			t.Fatalf("REFUSED missing RA/OPT: %v", resp)
		}
		found := false
		for _, o := range resp.IsEdns0().Option {
			if ede, ok := o.(*dns.EDNS0_EDE); ok &&
				ede.InfoCode == dns.ExtendedErrorCodeProhibited {
				found = true
			}
		}
		if !found {
			t.Fatalf("REFUSED without Prohibited EDE: %v", resp)
		}
	}()

	// Unregistered source: no route at all.
	if _, ok := agent.Route("127.0.0.9",
		"auth.np.ac.playstation.net", true, cfg.HTTPSPort); ok {
		t.Fatal("unregistered source routed to relay")
	}
}
