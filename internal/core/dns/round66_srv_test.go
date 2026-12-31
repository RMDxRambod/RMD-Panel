package dns

import (
	"testing"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
)

// Round 66: an SRV target that does not proxy for the client
// must never be learned as direct (tenant-wide poisoning via
// an attacker's own SRV record pointing at a game name).
func TestRound66SRVTargetMustProxyForClient(t *testing.T) {
	h := &Handler{matcher: matcher.NewMatcher()}
	client := &database.Client{
		Enabled: true, CustomPolicies: []string{"enable_playstation"}}
	mk := func(target string) *dns.Msg {
		m := new(dns.Msg)
		rr, err := dns.NewRR(
			"_svc._tcp.attacker.example. 300 IN SRV 0 5 25565 " + target)
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = []dns.RR{rr}
		return m
	}
	// Direct (non-proxied) target: never learned.
	h.rememberSRVDirectTargets(mk("example.com."), client)
	if h.isSRVDirectTarget("example.com") {
		t.Fatal("direct SRV target learned as srvDirect")
	}
	// Proxied target on an unrelayable port: learned (the
	// round-64 Minecraft-in-proxied-zone behaviour).
	h.rememberSRVDirectTargets(
		mk("auth.np.ac.playstation.net."), client)
	if !h.isSRVDirectTarget("auth.np.ac.playstation.net") {
		t.Fatal("proxied SRV target on unrelayable port not learned")
	}
}
