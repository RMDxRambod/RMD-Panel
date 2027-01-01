package dns

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
	"whiteprivatedns/internal/database"
)

// Round 78: the second CNAME hop. An answer served under
// directOverride (learned SRV/CNAME target, quota
// direct-only) teaches its own chain targets direct for this
// client IP, with the same guards as forced-direct learning:
// per-IP keying, TTL capped at srvServedTTLMax, and a plain
// proxied qname without the override still teaches nothing.
func TestRound78DirectOverrideChainLearning(t *testing.T) {
	h := &Handler{matcher: matcher.NewMatcher()}
	client := &database.Client{
		Enabled: true, CustomPolicies: []string{"enable_playstation"}}
	mk := func(records ...string) *dns.Msg {
		m := new(dns.Msg)
		for _, text := range records {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatal(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		return m
	}
	chain := func() *dns.Msg {
		return mk(
			"auth.np.ac.playstation.net. 3600 IN CNAME account.np.ac.playstation.net.",
			"account.np.ac.playstation.net. 3600 IN A 203.0.113.9")
	}

	// Guard intact: the same proxied qname without
	// directOverride teaches nothing.
	h.learnCNAMEDirectTargets(chain(),
		"auth.np.ac.playstation.net", client, "198.51.100.1", false)
	if h.isCNAMEDirectTarget(
		"account.np.ac.playstation.net", "198.51.100.1") {
		t.Fatal("proxied qname without directOverride taught its chain")
	}

	// With directOverride the final target is learned for
	// this client IP only, served TTL capped at 120.
	m := chain()
	h.learnCNAMEDirectTargets(m,
		"auth.np.ac.playstation.net", client, "198.51.100.1", true)
	if !h.isCNAMEDirectTarget(
		"account.np.ac.playstation.net", "198.51.100.1") {
		t.Fatal("directOverride chain target not learned")
	}
	if h.isCNAMEDirectTarget(
		"account.np.ac.playstation.net", "198.51.100.2") {
		t.Fatal("second-hop learning leaked to another client IP")
	}
	if got := m.Answer[0].Header().Ttl; got != srvServedTTLMax {
		t.Fatalf("served CNAME TTL = %d, want cap %d",
			got, srvServedTTLMax)
	}
}

// Round 78 wiring: a learned CNAME target answering through
// ProcessQuery (directOverride) teaches the next hop, so the
// client's follow-up A for the final target resolves direct
// instead of receiving the node IP.
func TestRound78LearnedTargetTeachesNextHop(t *testing.T) {
	c := cache.NewCache(1000, 60, 3600)
	defer c.Close()
	req := new(dns.Msg)
	req.SetQuestion("auth.np.ac.playstation.net.", dns.TypeA)
	resp := new(dns.Msg)
	resp.SetReply(req)
	for _, text := range []string{
		"auth.np.ac.playstation.net. 300 IN CNAME account.np.ac.playstation.net.",
		"account.np.ac.playstation.net. 300 IN A 203.0.113.9",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatal(err)
		}
		resp.Answer = append(resp.Answer, rr)
	}
	c.PutRequest(req, resp)

	access := &quotaAccess{client: &database.Client{
		ID: "c1", Name: "Player",
		CustomPolicies: []string{"enable_playstation"}}}
	pool := upstream.NewUpstreamPool(
		[]string{"192.0.2.1:53"}, 200*time.Millisecond, false, "")
	h := NewHandler(access, c, matcher.NewMatcher(), pool,
		nil, "198.51.100.1")
	h.SetRateLimit(0)
	// First hop already learned for this client (round 75).
	h.srvMu.Lock()
	h.cnameDirect = map[string]time.Time{
		"auth.np.ac.playstation.net|203.0.113.50": time.Now().Add(time.Minute),
	}
	h.srvMu.Unlock()

	got := h.ProcessQuery(req, "203.0.113.50", "TCP")
	found := false
	for _, ans := range got.Answer {
		if a, ok := ans.(*dns.A); ok && a.A.String() == "203.0.113.9" {
			found = true
		}
		if a, ok := ans.(*dns.A); ok && a.A.String() == "198.51.100.1" {
			t.Fatal("learned target answered with the node IP")
		}
	}
	if !found {
		t.Fatalf("answers = %v, want real chain A 203.0.113.9", got.Answer)
	}
	if !h.isCNAMEDirectTarget(
		"account.np.ac.playstation.net", "203.0.113.50") {
		t.Fatal("second hop not learned through ProcessQuery")
	}
}

// Round 78 wiring, quota leg: an over-quota proxied name
// served direct-only teaches its chain target too.
func TestRound78QuotaDirectTeachesChain(t *testing.T) {
	c := cache.NewCache(1000, 60, 3600)
	defer c.Close()
	req := new(dns.Msg)
	req.SetQuestion("playvalorant.com.", dns.TypeA)
	resp := new(dns.Msg)
	resp.SetReply(req)
	for _, text := range []string{
		"playvalorant.com. 300 IN CNAME auth.np.ac.playstation.net.",
		"auth.np.ac.playstation.net. 300 IN A 203.0.113.9",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatal(err)
		}
		resp.Answer = append(resp.Answer, rr)
	}
	c.PutRequest(req, resp)

	access := &quotaAccess{
		client:   &database.Client{ID: "c1", Name: "Metered"},
		exceeded: true}
	pool := upstream.NewUpstreamPool(
		[]string{"192.0.2.1:53"}, 200*time.Millisecond, false, "")
	h := NewHandler(access, c, matcher.NewMatcher(), pool,
		nil, "198.51.100.1")
	h.SetRateLimit(0)

	got := h.ProcessQuery(req, "203.0.113.50", "TCP")
	for _, ans := range got.Answer {
		if a, ok := ans.(*dns.A); ok && a.A.String() == "198.51.100.1" {
			t.Fatal("over-quota chain answered with the node IP")
		}
	}
	if !h.isCNAMEDirectTarget(
		"auth.np.ac.playstation.net", "203.0.113.50") {
		t.Fatal("quota direct-only chain target not learned")
	}
}
