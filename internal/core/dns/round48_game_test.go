package dns

import (
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
	"whiteprivatedns/internal/database"
)

// Round 48 DNS regressions, against answers shaped the way a real
// upstream returns them — SRV with additional addresses, a forced-direct
// A with an additional AAAA, a CNAME chain carrying the target's real
// A. Two clients with different policies share one handler and one
// cache, which is exactly where the leaks lived.

type round48Access struct{ byIP map[string]*database.Client }

func (a round48Access) IsIPAllowed(ip string) (*database.Client, bool) {
	c, ok := a.byIP[ip]
	return c, ok
}
func (a round48Access) IsAllowAll() bool { return false }

const (
	round48NodeIP = "198.51.100.1"
	round48RealIP = "203.0.113.9"
	round48RealV6 = "2001:db8::9"
	// Client who bought PlayStation/Epic/Roblox.
	round48ProxyIP = "192.0.2.10"
	// Client who bought only Steam: PlayStation names are direct
	// for them, so their answers carry real addresses.
	round48DirectIP = "192.0.2.11"
)

func round48Handler(t *testing.T) *Handler {
	t.Helper()

	// Answers are seeded into the cache in the shape an upstream
	// would have returned them (additional addresses included): the
	// handler reaches the cache only on the paths under test, and
	// filterBailiwick — the code being pinned — runs on cache hits
	// exactly as on fresh answers. (A fake UDP upstream would be
	// skipped in sandboxes that drop loopback datagrams.)
	c := cache.NewCache(1000, 60, 3600)
	t.Cleanup(c.Close)
	seed := func(name string, qtype uint16, records ...string) {
		t.Helper()
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(name), qtype)
		resp := new(dns.Msg)
		resp.SetReply(req)
		for _, text := range records {
			extra := strings.HasPrefix(text, "extra:")
			rr, err := dns.NewRR(strings.TrimPrefix(text, "extra:"))
			if err != nil {
				t.Fatalf("seed %s: %v", name, err)
			}
			if extra {
				resp.Extra = append(resp.Extra, rr)
			} else {
				resp.Answer = append(resp.Answer, rr)
			}
		}
		c.PutRequest(req, resp)
	}
	// SRV discovery inside a proxied zone, with the target's real
	// addresses in additional.
	seed("_xmpp-client._tcp.prod.ol.epicgames.com", dns.TypeSRV,
		"_xmpp-client._tcp.prod.ol.epicgames.com. 300 IN SRV 0 5 5222 xmpp-service-prod.ol.epicgames.com.",
		"extra:xmpp-service-prod.ol.epicgames.com. 300 IN A "+round48RealIP,
		"extra:xmpp-service-prod.ol.epicgames.com. 300 IN AAAA "+round48RealV6)
	// Forced-direct STUN A, with an additional AAAA (and A).
	seed("us.np.stun.playstation.net", dns.TypeA,
		"us.np.stun.playstation.net. 300 IN A "+round48RealIP,
		"extra:us.np.stun.playstation.net. 300 IN AAAA "+round48RealV6,
		"extra:us.np.stun.playstation.net. 300 IN A "+round48RealIP)
	// Forced-direct SRV form, additional AAAA behind the target.
	seed("_stun._udp.playstation.net", dns.TypeSRV,
		"_stun._udp.playstation.net. 300 IN SRV 0 5 3478 us.np.stun.playstation.net.",
		"extra:us.np.stun.playstation.net. 300 IN A "+round48RealIP,
		"extra:us.np.stun.playstation.net. 300 IN AAAA "+round48RealV6)
	// CNAME aliases into a PlayStation account host, chain carrying
	// the real A. Two aliases so both policy orders can run against
	// the same stored full chain.
	for _, alias := range []string{"alias1.example.test", "alias2.example.test"} {
		seed(alias, dns.TypeA,
			alias+". 300 IN CNAME auth.np.ac.playstation.net.",
			"auth.np.ac.playstation.net. 300 IN A "+round48RealIP)
	}

	pool := upstream.NewUpstreamPool(
		[]string{"192.0.2.1:53"}, 200*time.Millisecond, false, "")
	access := round48Access{byIP: map[string]*database.Client{
		round48ProxyIP: {
			Name: "proxy", Enabled: true,
			CustomPolicies: []string{"enable_playstation", "enable_epic", "enable_roblox"},
		},
		round48DirectIP: {
			Name: "direct", Enabled: true,
			CustomPolicies: []string{"enable_steam"},
		},
	}}
	h := NewHandler(access, c, matcher.NewMatcher(), pool, nil, round48NodeIP)
	h.SetRateLimit(0)
	return h
}

func round48Ask(t *testing.T, h *Handler, clientIP, name string, qtype uint16) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), qtype)
	req.RecursionDesired = true
	resp := h.ProcessQuery(req, clientIP, "UDP")
	if resp == nil {
		t.Fatalf("%s %s for %s: no reply", name, dns.TypeToString[qtype], clientIP)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("%s %s for %s: rcode %s, want NOERROR",
			name, dns.TypeToString[qtype], clientIP, dns.RcodeToString[resp.Rcode])
	}
	return resp
}

// addressRecords collects every A/AAAA in answer+additional.
func round48Addresses(resp *dns.Msg) []string {
	var out []string
	for _, rr := range append(append([]dns.RR{}, resp.Answer...), resp.Extra...) {
		switch v := rr.(type) {
		case *dns.A:
			out = append(out, v.A.String())
		case *dns.AAAA:
			out = append(out, v.AAAA.String())
		}
	}
	return out
}

// SRV inside a proxied zone is answered from upstream (discovery),
// but the target's real addresses never ride in additional. Other
// qtypes of a proxied name still sink.
func TestRound48ProxiedSRVIsAnsweredWithoutAddressLeak(t *testing.T) {
	h := round48Handler(t)

	resp := round48Ask(t, h, round48ProxyIP,
		"_xmpp-client._tcp.prod.ol.epicgames.com", dns.TypeSRV)
	var srv *dns.SRV
	for _, rr := range resp.Answer {
		if v, ok := rr.(*dns.SRV); ok {
			srv = v
		}
	}
	if srv == nil {
		t.Fatalf("SRV answer = %v, want the upstream SRV record, not an empty sink", resp.Answer)
	}
	if srv.Port != 5222 || srv.Target != "xmpp-service-prod.ol.epicgames.com." {
		t.Errorf("SRV = %v, want port 5222 target xmpp-service-prod.ol.epicgames.com.", srv)
	}
	if got := round48Addresses(resp); len(got) != 0 {
		t.Errorf("SRV reply carries addresses %v, want none (additional leak)", got)
	}

	// Second ask is a cache hit under the same policy: same result.
	resp = round48Ask(t, h, round48ProxyIP,
		"_xmpp-client._tcp.prod.ol.epicgames.com", dns.TypeSRV)
	if len(resp.Answer) != 1 || len(round48Addresses(resp)) != 0 {
		t.Errorf("cached SRV reply = %v / %v, want SRV only", resp.Answer, resp.Extra)
	}

	// The exception is SRV only: TXT of a proxied name still sinks.
	resp = round48Ask(t, h, round48ProxyIP, "auth.np.ac.playstation.net", dns.TypeTXT)
	if len(resp.Answer) != 0 {
		t.Errorf("proxied TXT answer = %v, want empty sink", resp.Answer)
	}
	// And the SRV target's A is the ordinary proxy answer.
	resp = round48Ask(t, h, round48ProxyIP, "xmpp-service-prod.ol.epicgames.com", dns.TypeA)
	if got := answerIPs(resp); len(got) != 1 || got[0] != round48NodeIP {
		t.Errorf("SRV target A = %v, want [%s]", got, round48NodeIP)
	}
}

// A forced-direct name's additional AAAA is stripped on the fresh
// answer and on the cache hit; the real A still flows.
func TestRound48ForcedDirectAdditionalAAAAIsStripped(t *testing.T) {
	h := round48Handler(t)

	for i := 0; i < 2; i++ { // fresh, then cached
		resp := round48Ask(t, h, round48ProxyIP, "us.np.stun.playstation.net", dns.TypeA)
		if got := answerIPs(resp); len(got) != 1 || got[0] != round48RealIP {
			t.Fatalf("ask %d: STUN A = %v, want [%s]", i, got, round48RealIP)
		}
		for _, ip := range round48Addresses(resp) {
			if ip == round48RealV6 {
				t.Errorf("ask %d: forced-direct reply leaks additional AAAA %s", i, ip)
			}
		}
	}

	resp := round48Ask(t, h, round48ProxyIP, "_stun._udp.playstation.net", dns.TypeSRV)
	if len(resp.Answer) != 1 {
		t.Fatalf("STUN SRV answer = %v, want the SRV record", resp.Answer)
	}
	for _, ip := range round48Addresses(resp) {
		if ip == round48RealV6 {
			t.Errorf("STUN SRV reply leaks additional AAAA %s", ip)
		}
	}
}

// A CNAME chain cached under one client's policy must not serve the
// real target address to a client whose policy proxies the target —
// in either fetch order.
func TestRound48CNAMECacheDoesNotCrossPolicies(t *testing.T) {
	h := round48Handler(t)

	// Direct-policy client first: full chain, and it is cached.
	resp := round48Ask(t, h, round48DirectIP, "alias1.example.test", dns.TypeA)
	if got := answerIPs(resp); len(got) != 1 || got[0] != round48RealIP {
		t.Fatalf("direct-policy alias A = %v, want [%s]", got, round48RealIP)
	}
	// Proxy-policy client, same name: CNAME only, no real address.
	resp = round48Ask(t, h, round48ProxyIP, "alias1.example.test", dns.TypeA)
	if got := round48Addresses(resp); len(got) != 0 {
		t.Errorf("proxy-policy alias reply carries %v, want CNAME only (cache crossed policies)", got)
	}
	if len(resp.Answer) != 1 {
		t.Errorf("proxy-policy alias answer = %v, want the single CNAME", resp.Answer)
	}

	// Proxy-policy first on a fresh alias: truncated at the CNAME.
	resp = round48Ask(t, h, round48ProxyIP, "alias2.example.test", dns.TypeA)
	if got := round48Addresses(resp); len(got) != 0 {
		t.Errorf("proxy-policy alias2 reply carries %v, want CNAME only", got)
	}
	// Direct-policy second: the stored full chain is still there
	// for the client entitled to it — filtering is per-ask, it does
	// not destroy the cached entry for everyone else.
	resp = round48Ask(t, h, round48DirectIP, "alias2.example.test", dns.TypeA)
	if got := answerIPs(resp); len(got) != 1 || got[0] != round48RealIP {
		t.Errorf("direct-policy alias2 A = %v, want [%s]", got, round48RealIP)
	}
}

// Round 48 veto removal at the answer level: PlayStation packages
// and Roblox setup resolve to the node for a subscriber who bought
// those games.
func TestRound48DownloadTreesResolveToNode(t *testing.T) {
	h := round48Handler(t)
	for _, name := range []string{
		"gs2.ww.prod.dl.playstation.net",
		"dl.playstation.net",
		"setup.rbxcdn.com",
	} {
		resp := round48Ask(t, h, round48ProxyIP, name, dns.TypeA)
		if got := answerIPs(resp); len(got) != 1 || got[0] != round48NodeIP {
			t.Errorf("%s A = %v, want [%s]", name, got, round48NodeIP)
		}
		resp = round48Ask(t, h, round48ProxyIP, name, dns.TypeAAAA)
		if len(resp.Answer) != 0 {
			t.Errorf("%s AAAA = %v, want empty sink", name, resp.Answer)
		}
	}
}
