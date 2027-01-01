package dns

import (
	"fmt"
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
)

// Round 77: SRV direct-target learning gets the per-IP cap
// the CNAME learning already had. One client could fill the
// global table with unexpired entries and every other
// client's unrelayable target stopped learning.
func TestRound77SRVLearningPerIPCap(t *testing.T) {
	h := &Handler{matcher: matcher.NewMatcher()}
	client := &database.Client{
		Enabled: true, CustomPolicies: []string{"enable_playstation"}}
	mk := func(target string, ttl int) *dns.Msg {
		m := new(dns.Msg)
		rec, err := dns.NewRR(fmt.Sprintf(
			"_svc._udp.direct.example. %d IN SRV 0 5 25565 %s.",
			ttl, target))
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = []dns.RR{rec}
		return m
	}
	// Distinct proxied targets under a wildcarded zone.
	for i := 0; i < srvDirectPerIPCap+10; i++ {
		h.learnSRVDirectTargets(
			mk(fmt.Sprintf("t%d.playstation.net", i), 300),
			client, "198.51.100.1")
	}
	learned := 0
	for i := 0; i < srvDirectPerIPCap+10; i++ {
		if h.isSRVDirectTarget(
			fmt.Sprintf("t%d.playstation.net", i),
			"198.51.100.1") {
			learned++
		}
	}
	if learned != srvDirectPerIPCap {
		t.Fatalf("learned %d targets for one IP, want cap %d",
			learned, srvDirectPerIPCap)
	}
	// Another client is unaffected by the first one's flood.
	h.learnSRVDirectTargets(
		mk("auth.np.ac.playstation.net", 300),
		client, "198.51.100.2")
	if !h.isSRVDirectTarget(
		"auth.np.ac.playstation.net", "198.51.100.2") {
		t.Fatal("second client's target blocked by first client's flood")
	}
	// Re-teaching an already-learned target still refreshes
	// it at the cap (exists check precedes the cap).
	h.learnSRVDirectTargets(
		mk("t0.playstation.net", 300), client, "198.51.100.1")
	if !h.isSRVDirectTarget("t0.playstation.net", "198.51.100.1") {
		t.Fatal("re-teach at cap dropped a learned target")
	}
	// No client IP: nothing learns under a shared key, and
	// the lookup side never matches an address-less caller.
	h.learnSRVDirectTargets(
		mk("auth.np.ac.playstation.net", 300), client, "")
	if h.isSRVDirectTarget("auth.np.ac.playstation.net", "") {
		t.Fatal("address-less SRV learning matched")
	}
	// Zero served TTL teaches nothing.
	h.learnSRVDirectTargets(
		mk("zero.playstation.net", 0), client, "198.51.100.3")
	if h.isSRVDirectTarget("zero.playstation.net", "198.51.100.3") {
		t.Fatal("zero-TTL SRV answer taught a target")
	}
}

// Round 77: handler-rebuild inheritance enforces the same
// per-IP caps, so a pre-cap table cannot re-import a flood.
func TestRound77InheritEnforcesPerIPCap(t *testing.T) {
	prev := &Handler{
		srvDirect:   map[string]time.Time{},
		cnameDirect: map[string]time.Time{},
	}
	until := time.Now().Add(time.Minute)
	for i := 0; i < srvDirectPerIPCap+20; i++ {
		prev.srvDirect[fmt.Sprintf(
			"t%d.playstation.net|198.51.100.1", i)] = until
	}
	for i := 0; i < cnameDirectPerIPCap+20; i++ {
		prev.cnameDirect[fmt.Sprintf(
			"c%d.playstation.net|198.51.100.1", i)] = until
	}
	prev.srvDirect["auth.np.ac.playstation.net|"] = until
	h := &Handler{}
	h.InheritSRVDirectFrom(prev)
	if len(h.srvDirect) != srvDirectPerIPCap {
		t.Fatalf("inherited %d SRV entries, want cap %d",
			len(h.srvDirect), srvDirectPerIPCap)
	}
	if len(h.cnameDirect) != cnameDirectPerIPCap {
		t.Fatalf("inherited %d CNAME entries, want cap %d",
			len(h.cnameDirect), cnameDirectPerIPCap)
	}
	if h.isSRVDirectTarget("auth.np.ac.playstation.net", "") {
		t.Fatal("address-less entry inherited")
	}
}
