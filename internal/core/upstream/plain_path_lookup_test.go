package upstream

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Plain-path relay resolution: LookupIP/LookupCNAMEChain go
// through the pool (the subscriber DNS upstreams), follow
// CNAME-only answers, and report the chain the relay
// admission checks against the matcher.

func fakeUpstream(t *testing.T) *UpstreamPool {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("UDP loopback unavailable in this sandbox: %v", err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.RecursionAvailable = true
		if len(r.Question) == 1 {
			q := r.Question[0]
			switch q.Name {
			case "game-auth.example.net.":
				// Direct name chaining into a proxied name.
				rr, _ := dns.NewRR(
					"game-auth.example.net. 60 IN CNAME auth.np.ac.playstation.net.")
				resp.Answer = append(resp.Answer, rr)
			case "auth.np.ac.playstation.net.":
				if q.Qtype == dns.TypeA {
					rr, _ := dns.NewRR(
						"auth.np.ac.playstation.net. 60 IN A 45.33.20.20")
					resp.Answer = append(resp.Answer, rr)
				}
			case "cdn.example.net.":
				// CNAME-only A answer; target carries the A.
				rr, _ := dns.NewRR(
					"cdn.example.net. 60 IN CNAME edge.example.net.")
				resp.Answer = append(resp.Answer, rr)
			case "edge.example.net.":
				if q.Qtype == dns.TypeA {
					rr, _ := dns.NewRR(
						"edge.example.net. 60 IN A 45.33.20.21")
					resp.Answer = append(resp.Answer, rr)
				}
			}
		}
		_ = w.WriteMsg(resp)
	})
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	// Some sandboxes bind UDP but drop loopback datagrams;
	// probe once and skip there (CI exercises the real path).
	probe := new(dns.Msg)
	probe.SetQuestion("auth.np.ac.playstation.net.", dns.TypeA)
	client := &dns.Client{Net: "udp", Timeout: 300 * time.Millisecond}
	if _, _, err := client.Exchange(probe, pc.LocalAddr().String()); err != nil {
		t.Skipf("UDP loopback datagrams dropped in this sandbox: %v", err)
	}
	return NewUpstreamPool(
		[]string{pc.LocalAddr().String()}, 2*time.Second, false, "")
}

func TestPoolLookupIPAndCNAMEChain(t *testing.T) {
	pool := fakeUpstream(t)
	ctx := context.Background()

	addrs, err := pool.LookupIP(ctx, "auth.np.ac.playstation.net")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0].String() != "45.33.20.20" {
		t.Fatalf("LookupIP = %v", addrs)
	}

	// CNAME-only answer still resolves to the target's A.
	addrs, err = pool.LookupIP(ctx, "cdn.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0].String() != "45.33.20.21" {
		t.Fatalf("LookupIP CNAME-only = %v", addrs)
	}

	chain, err := pool.LookupCNAMEChain(ctx, "game-auth.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 1 || chain[0] != "auth.np.ac.playstation.net" {
		t.Fatalf("chain = %v", chain)
	}

	chain, err = pool.LookupCNAMEChain(ctx, "auth.np.ac.playstation.net")
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 0 {
		t.Fatalf("chain for terminal name = %v", chain)
	}
}

// Round 57: AAAA answering first and alone must not starve
// the relay of the A leg still in flight (nodes with broken
// IPv6 egress dialled only v6 and the game died at the
// relay). A short grace collects the A answer.
func TestRound57LookupIPWaitsForAWhenAAAAFirst(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("UDP loopback unavailable: %v", err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.RecursionAvailable = true
		if len(r.Question) == 1 {
			switch r.Question[0].Qtype {
			case dns.TypeAAAA:
				rr, _ := dns.NewRR("dual.example.net. 60 IN AAAA 2606:4700:4700::1111")
				resp.Answer = append(resp.Answer, rr)
			case dns.TypeA:
				rr, _ := dns.NewRR("dual.example.net. 60 IN A 45.33.20.30")
				resp.Answer = append(resp.Answer, rr)
				go func() {
					time.Sleep(100 * time.Millisecond)
					_ = w.WriteMsg(resp)
				}()
				return
			}
		}
		_ = w.WriteMsg(resp)
	})
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	probe := new(dns.Msg)
	probe.SetQuestion("dual.example.net.", dns.TypeAAAA)
	client := &dns.Client{Net: "udp", Timeout: 300 * time.Millisecond}
	if _, _, err := client.Exchange(probe, pc.LocalAddr().String()); err != nil {
		t.Skipf("UDP loopback datagrams dropped in this sandbox: %v", err)
	}
	pool := NewUpstreamPool(
		[]string{pc.LocalAddr().String()}, 2*time.Second, false, "")
	addrs, err := pool.LookupIP(context.Background(), "dual.example.net")
	if err != nil {
		t.Fatal(err)
	}
	hasV4 := false
	for _, a := range addrs {
		if a.Is4() {
			hasV4 = true
		}
	}
	if !hasV4 {
		t.Fatalf("LookupIP = %v, want the A leg collected too", addrs)
	}
}
