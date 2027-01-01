package dns

import (
	"fmt"
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
	"whiteprivatedns/internal/database"
)

// Round 75: CNAME targets of a forced-direct name are learned
// direct per client IP for the served TTL (cap 120), with
// anti-poisoning guards; quota degrades to direct-only.
func TestRound75CNAMEDirectLearning(t *testing.T) {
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
	// Forced-direct STUN name chaining into a proxied account
	// host: the target is learned for this client only, TTL
	// capped at 120 in the served answer and the window.
	m := mk("x.stun.playstation.net. 3600 IN CNAME auth.np.ac.playstation.net.",
		"auth.np.ac.playstation.net. 3600 IN A 203.0.113.9")
	h.learnCNAMEDirectTargets(m, "x.stun.playstation.net",
		client, "198.51.100.1", false)
	if !h.isCNAMEDirectTarget(
		"auth.np.ac.playstation.net", "198.51.100.1") {
		t.Fatal("forced-direct CNAME target not learned")
	}
	if h.isCNAMEDirectTarget(
		"auth.np.ac.playstation.net", "198.51.100.2") {
		t.Fatal("CNAME-direct leaked to another client IP")
	}
	if got := m.Answer[0].Header().Ttl; got != srvServedTTLMax {
		t.Fatalf("served CNAME TTL = %d, want cap %d",
			got, srvServedTTLMax)
	}
	// A non-forced qname teaches nothing (poisoning guard).
	h.learnCNAMEDirectTargets(
		mk("alias.example.test. 300 IN CNAME auth.np.ac.playstation.net."),
		"alias.example.test", client, "198.51.100.3", false)
	if h.isCNAMEDirectTarget(
		"auth.np.ac.playstation.net", "198.51.100.3") {
		t.Fatal("plain direct qname taught a CNAME target")
	}
	// Empty client IP never learns (no shared bucket).
	h.learnCNAMEDirectTargets(
		mk("x.stun.playstation.net. 300 IN CNAME auth.np.ac.playstation.net."),
		"x.stun.playstation.net", client, "", false)
	if h.isCNAMEDirectTarget("auth.np.ac.playstation.net", "") {
		t.Fatal("empty client IP learned a CNAME target")
	}
	// Per-IP cap: a full bucket refuses new targets.
	h.srvMu.Lock()
	if h.cnameDirect == nil {
		h.cnameDirect = map[string]time.Time{}
	}
	for i := 0; i < cnameDirectPerIPCap; i++ {
		h.cnameDirect[fmt.Sprintf("h%d.example|198.51.100.9", i)] =
			time.Now().Add(time.Minute)
	}
	h.srvMu.Unlock()
	h.learnCNAMEDirectTargets(
		mk("x.stun.playstation.net. 300 IN CNAME auth.np.ac.playstation.net."),
		"x.stun.playstation.net", client, "198.51.100.9", false)
	if h.isCNAMEDirectTarget(
		"auth.np.ac.playstation.net", "198.51.100.9") {
		t.Fatal("per-IP CNAME cap not enforced")
	}
}

// Round 75: quota-exceeded proxied A returns the real
// upstream A (direct-only), never REFUSED, never node IP.
func TestRound75QuotaDirectOnlyRealA(t *testing.T) {
	c := cache.NewCache(1000, 60, 3600)
	defer c.Close()
	req := new(dns.Msg)
	req.SetQuestion("playvalorant.com.", dns.TypeA)
	resp := new(dns.Msg)
	resp.SetReply(req)
	rr, err := dns.NewRR("playvalorant.com. 300 IN A 203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	resp.Answer = []dns.RR{rr}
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
	if got == nil || got.Rcode == dns.RcodeRefused {
		t.Fatalf("over-quota A = %v, want direct-only answer", got)
	}
	found := false
	for _, ans := range got.Answer {
		if a, ok := ans.(*dns.A); ok {
			if a.A.String() == "198.51.100.1" {
				t.Fatal("over-quota A carried the node IP")
			}
			if a.A.String() == "203.0.113.9" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("over-quota A answers = %v, want real 203.0.113.9",
			got.Answer)
	}
}
