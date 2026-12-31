package dns

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
)

// Round 71: SRV direct-target learning is independent of the
// qname's verdict, the transport is the owner's second label,
// and the learning window equals the served TTL (capped 120).
func TestRound71SRVLearning(t *testing.T) {
	h := &Handler{matcher: matcher.NewMatcher()}
	client := &database.Client{
		Enabled: true, CustomPolicies: []string{"enable_playstation"}}
	mk := func(rr string) *dns.Msg {
		m := new(dns.Msg)
		rec, err := dns.NewRR(rr)
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = []dns.RR{rec}
		return m
	}
	until := func(ip string) time.Duration {
		h.srvMu.Lock()
		defer h.srvMu.Unlock()
		return time.Until(
			h.srvDirect["auth.np.ac.playstation.net|"+ip])
	}

	// A direct (non-proxied) qname still teaches its proxied
	// target: the handler now calls learnSRVDirectTargets for
	// every SRV answer, and the target check is the guard.
	m := mk("_svc._tcp.direct.example. 3600 IN SRV 0 5 25565 auth.np.ac.playstation.net.")
	h.learnSRVDirectTargets(m, client, "198.51.100.1")
	if !h.isSRVDirectTarget(
		"auth.np.ac.playstation.net", "198.51.100.1") {
		t.Fatal("proxied target of a direct qname not learned")
	}
	// Served TTL capped at 120 and the window equals it.
	if got := m.Answer[0].Header().Ttl; got != srvServedTTLMax {
		t.Fatalf("served SRV TTL = %d, want cap %d",
			got, srvServedTTLMax)
	}
	if d := until("198.51.100.1"); d <= 115*time.Second ||
		d > 120*time.Second {
		t.Fatalf("learning window = %v, want ~120s", d)
	}

	// Short served TTL: no floor past the served answer.
	m2 := mk("_svc._tcp.direct.example. 30 IN SRV 0 5 25565 auth.np.ac.playstation.net.")
	h.learnSRVDirectTargets(m2, client, "198.51.100.2")
	if got := m2.Answer[0].Header().Ttl; got != 30 {
		t.Fatalf("served SRV TTL = %d, want 30", got)
	}
	if d := until("198.51.100.2"); d <= 25*time.Second ||
		d > 30*time.Second {
		t.Fatalf("learning window = %v, want ~30s", d)
	}

	// Transport is the second label: "_tcp" deeper in the
	// owner is not the transport, so even a relay port
	// learns direct; a real _tcp owner on a relay port does
	// not.
	h.learnSRVDirectTargets(mk(
		"x.y._tcp.example. 300 IN SRV 0 5 5223 auth.np.ac.playstation.net."),
		client, "198.51.100.3")
	if !h.isSRVDirectTarget(
		"auth.np.ac.playstation.net", "198.51.100.3") {
		t.Fatal("_tcp as third label wrongly read as TCP transport")
	}
	h.learnSRVDirectTargets(mk(
		"_xmpp._tcp.example. 300 IN SRV 0 5 5223 auth.np.ac.playstation.net."),
		client, "198.51.100.4")
	if h.isSRVDirectTarget(
		"auth.np.ac.playstation.net", "198.51.100.4") {
		t.Fatal("TCP SRV on a relay port wrongly learned direct")
	}
}
