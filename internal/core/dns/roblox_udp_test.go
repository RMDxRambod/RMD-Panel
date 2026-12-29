package dns

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
)

// Roblox regression at the answer level. Direct answers are seeded
// into the cache with a distinct "real" address — the handler's
// direct path serves the cache before upstream, and the upstream
// exchange itself is unchanged code covered by its own tests — so
// what is pinned here is the matcher-to-handler answer selection:
//
//   - a qdmux game-endpoint name's A query returns the real
//     address, never the node/relay address: the client's QUIC/UDP
//     session must reach Roblox's edge, and this relay is TCP/SNI
//     only, so rewriting the name removes the game while login
//     keeps working;
//   - its AAAA/HTTPS/SVCB queries are sunk empty NOERROR even with
//     a real AAAA sitting in cache, so no IPv6 or SVCB hint sends
//     the session down a path this IPv4 product does not carry;
//   - a STUN name under the roblox.com wildcard takes the same
//     direct path;
//   - proxied login/API/captcha names return the node address and
//     their AAAA/HTTPS/SVCB answers are sunk, so nothing leaks the
//     real address around the relay.
func TestRobloxGameAndAccountAnswers(t *testing.T) {
	const (
		nodeIP = "198.51.100.1" // relay address proxied A answers carry
		realIP = "203.0.113.9"  // seeded "real upstream" address
		realV6 = "2001:db8::9"
		// Join-script game endpoint shape:
		// <token>-<machine>-<port>.<edge>.qdmux.roblox.com
		qdmux = "0123456789abcdef0123456789abcdef-80741011-c001.80741012.qdmux.roblox.com"
	)

	c := cache.NewCache(1000, 60, 3600)
	t.Cleanup(c.Close)
	seed := func(name string, qtype uint16, rrText string) {
		t.Helper()
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(name), qtype)
		resp := new(dns.Msg)
		resp.SetReply(req)
		rr, err := dns.NewRR(rrText)
		if err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
		resp.Answer = append(resp.Answer, rr)
		c.PutRequest(req, resp)
	}
	for _, name := range []string{qdmux, "stun.roblox.com"} {
		seed(name, dns.TypeA, dns.Fqdn(name)+" 300 IN A "+realIP)
	}
	// A real AAAA in cache must not leak past the forced-direct sink.
	seed(qdmux, dns.TypeAAAA, dns.Fqdn(qdmux)+" 300 IN AAAA "+realV6)
	seed("stun.roblox.com", dns.TypeAAAA, "stun.roblox.com. 300 IN AAAA "+realV6)

	u := upstream.NewUpstreamPool([]string{"192.0.2.1:53"}, 200*time.Millisecond, false, "")
	h := NewHandler(&dummyAccess{}, c, matcher.NewMatcher(), u, nil, nodeIP)
	h.SetRateLimit(0)

	ask := func(name string, qtype uint16) *dns.Msg {
		t.Helper()
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(name), qtype)
		resp := h.ProcessQuery(req, "127.0.0.1", "UDP")
		if resp == nil {
			t.Fatalf("%s %s: no reply", name, dns.TypeToString[qtype])
		}
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("%s %s: rcode = %s, want NOERROR", name, dns.TypeToString[qtype], dns.RcodeToString[resp.Rcode])
		}
		return resp
	}
	wantA := func(name, want string) {
		t.Helper()
		got := answerIPs(ask(name, dns.TypeA))
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s A = %v, want [%s]", name, got, want)
		}
	}
	wantEmpty := func(name string, qtype uint16) {
		t.Helper()
		resp := ask(name, qtype)
		if len(resp.Answer) != 0 {
			t.Errorf("%s %s answers = %v, want empty NOERROR sink", name, dns.TypeToString[qtype], resp.Answer)
		}
	}

	// Game plane (UDP/QUIC): real A, sunk AAAA/SVCB/HTTPS.
	wantA(qdmux, realIP)
	wantEmpty(qdmux, dns.TypeAAAA)
	wantEmpty(qdmux, dns.TypeSVCB)
	wantEmpty(qdmux, dns.TypeHTTPS)
	// NAT traversal under the same wildcard zone.
	wantA("stun.roblox.com", realIP)
	wantEmpty("stun.roblox.com", dns.TypeAAAA)
	wantEmpty("stun.roblox.com", dns.TypeSVCB)

	// Account plane (TCP/HTTPS): node A, no AAAA/SVCB leak.
	for _, name := range []string{
		"www.roblox.com",
		"auth.roblox.com",
		"gamejoin.roblox.com",
		"assetdelivery.roblox.com",
		"cdn.arkoselabs.com",
		"roblox-api.arkoselabs.com",
		"c0.rbxcdn.com",
	} {
		wantA(name, nodeIP)
		wantEmpty(name, dns.TypeAAAA)
		wantEmpty(name, dns.TypeSVCB)
		wantEmpty(name, dns.TypeHTTPS)
	}
}
