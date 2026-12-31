package dns

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
)

// Round 47 regression at the answer level. Direct answers are seeded
// into the cache with a distinct "real" address — the handler's direct
// path serves the cache before upstream, and the upstream exchange
// itself is unchanged code covered by its own tests — so what is
// pinned here is the matcher-to-handler answer selection:
//
//   - a PlayStation STUN name's A query returns the real address,
//     never the node/relay address: the binding request must reach
//     Sony's STUN server or the console reports NAT Failed;
//   - its AAAA/HTTPS/SVCB queries are sunk empty NOERROR even with a
//     real AAAA sitting in cache, so the NAT test is not sent down an
//     IPv6 path this IPv4 product lacks;
//   - a proxied PSN account name's A query returns the node address
//     and its AAAA is sunk, as before;
//   - profile/upload hosts and (round 48) package hosts inside the
//     dl tree return the node address: the downloads veto no longer
//     sends Sony's package tree direct, where downloads stalled.
func TestPlayStationNATAndProfileAnswers(t *testing.T) {
	const (
		nodeIP = "198.51.100.1" // relay address proxied A answers carry
		realIP = "203.0.113.9"  // seeded "real upstream" address
		realV6 = "2001:db8::9"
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
	for _, name := range []string{
		"us.np.stun.playstation.net",
		"ena.net.playstation.net",
		"np.communication.playstation.net",
		"stun.xboxlive.com",
		"gs2.ww.prod.dl.playstation.net",
	} {
		seed(name, dns.TypeA, dns.Fqdn(name)+" 300 IN A "+realIP)
	}
	// A real AAAA in cache must not leak past the forced-direct sink.
	seed("us.np.stun.playstation.net", dns.TypeAAAA,
		"us.np.stun.playstation.net. 300 IN AAAA "+realV6)
	seed("np.communication.playstation.net", dns.TypeAAAA,
		"np.communication.playstation.net. 300 IN AAAA "+realV6)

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

	// STUN/NAT plane: real A, sunk AAAA/SVCB/HTTPS.
	wantA("us.np.stun.playstation.net", realIP)
	wantEmpty("us.np.stun.playstation.net", dns.TypeAAAA)
	wantEmpty("us.np.stun.playstation.net", dns.TypeSVCB)
	wantEmpty("us.np.stun.playstation.net", dns.TypeHTTPS)
	// Connection-test and push names take the same direct path.
	wantA("ena.net.playstation.net", realIP)
	// Round 71: communication plane direct again (binary framing;
	// the round-69 proxy experiment failed the live 1.2.19 test).
	wantA("np.communication.playstation.net", realIP)
	wantEmpty("np.communication.playstation.net", dns.TypeAAAA)
	// A STUN label inside another publisher's wildcard zone too.
	wantA("stun.xboxlive.com", realIP)

	// Account/profile plane: proxied TCP, node address, AAAA sunk.
	wantA("auth.np.ac.playstation.net", nodeIP)
	wantEmpty("auth.np.ac.playstation.net", dns.TypeAAAA)
	wantA("us-prof.np.community.playstation.net", nodeIP)
	wantA("image.api.playstation.com", nodeIP)
	wantA("ca.account.sony.com", nodeIP)

	// Round 55: bulk packages direct (seeded real address
	// served); profile/upload inside the tree stay proxied.
	wantA("gs2.ww.prod.dl.playstation.net", realIP)
	wantA("psn-rsc.prod.dl.playstation.net", nodeIP)
	wantA("a.upload.dl.playstation.net", nodeIP)
}
