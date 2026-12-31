package dns

import (
	"testing"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/matcher"
)

// Round 62: a DIRECT name whose HTTPS/SVCB answer points at a
// proxied target must not hand the client that target's real
// ipv4hint/ipv6hint. filterBailiwick judged only the record
// OWNER (the direct qname), so a game API name outside the
// presets chaining into a proxied CDN name leaked the real
// address in the hint and the client connected direct --
// region-blocked -- while the A path for the same name was
// correctly truncated at the CNAME and steered to the relay.
func TestRound62SVCBHintToProxiedTargetIsDropped(t *testing.T) {
	m := matcher.NewMatcher()
	m.SetAllowedPlans([]string{"gaming"})
	h := &Handler{matcher: m}

	req := new(dns.Msg)
	req.SetQuestion("game-api.example.net.", dns.TypeHTTPS)
	resp := new(dns.Msg)
	resp.SetReply(req)
	https, err := dns.NewRR("game-api.example.net. 60 IN HTTPS 1 auth.np.ac.playstation.net. alpn=h2 ipv4hint=45.33.20.20")
	if err != nil {
		t.Fatal(err)
	}
	resp.Answer = append(resp.Answer, https)
	h.filterBailiwick(resp, req, nil)
	if len(resp.Answer) != 0 {
		t.Fatalf("HTTPS record to proxied target survived: %v", resp.Answer)
	}

	// AliasMode (priority 0) to a proxied target is the same
	// bypass with no hint at all.
	resp2 := new(dns.Msg)
	resp2.SetReply(req)
	alias, err := dns.NewRR("game-api.example.net. 60 IN HTTPS 0 auth.np.ac.playstation.net.")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Answer = append(resp2.Answer, alias)
	h.filterBailiwick(resp2, req, nil)
	if len(resp2.Answer) != 0 {
		t.Fatalf("HTTPS AliasMode to proxied target survived: %v", resp2.Answer)
	}

	// Round 68: even a direct target's HTTPS record is
	// dropped -- ipv6hint/QUIC legs break the IPv4 single-DNS
	// path; the stub falls back to the A query.
	resp3 := new(dns.Msg)
	resp3.SetReply(req)
	direct, err := dns.NewRR("game-api.example.net. 60 IN HTTPS 1 edge.example.net. alpn=h2 ipv4hint=45.33.20.21")
	if err != nil {
		t.Fatal(err)
	}
	resp3.Answer = append(resp3.Answer, direct)
	h.filterBailiwick(resp3, req, nil)
	if len(resp3.Answer) != 0 {
		t.Fatalf("HTTPS record to direct target survived round 68 sink: %v", resp3.Answer)
	}
}

// Round 62: UDP answers are capped at 1232 bytes (DNS Flag
// Day), not the client's advertised 4096/65535. A 4 KB
// datagram fragments on the mobile-hotspot/CGNAT path a
// console actually sits on, fragments are dropped by
// middleboxes, and the stub retries the same oversized
// answer until it times out -- "DNS connects, game does
// not". TC=1 at 1232 sends the stub to TCP 53, which the
// node serves and the firewall opens.
func TestRound62UDPSizeCappedAt1232(t *testing.T) {
	for _, adv := range []uint16{1232, 4096, 65535} {
		req := new(dns.Msg)
		req.SetQuestion("example.com.", dns.TypeA)
		req.SetEdns0(adv, false)
		if got := udpSize(req); got != 1232 {
			t.Errorf("udpSize(advertised %d) = %d, want 1232", adv, got)
		}
	}
}
