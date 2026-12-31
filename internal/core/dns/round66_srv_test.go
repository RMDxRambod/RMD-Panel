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
	h.rememberSRVDirectTargets(mk("example.com."), client, "198.51.100.1")
	if h.isSRVDirectTarget("example.com", "198.51.100.1") {
		t.Fatal("direct SRV target learned as srvDirect")
	}
	// Proxied target on an unrelayable port: learned (the
	// round-64 Minecraft-in-proxied-zone behaviour).
	h.rememberSRVDirectTargets(
		mk("auth.np.ac.playstation.net."), client, "198.51.100.1")
	if !h.isSRVDirectTarget("auth.np.ac.playstation.net", "198.51.100.1") {
		t.Fatal("proxied SRV target on unrelayable port not learned")
	}
}

// Round 67: SRV-direct is per-client -- another subscriber
// keeps the proxied HTTPS path to the same host.
func TestRound67SRVDirectPerClient(t *testing.T) {
	h := &Handler{matcher: matcher.NewMatcher()}
	client := &database.Client{
		Enabled: true, CustomPolicies: []string{"enable_playstation"}}
	m := new(dns.Msg)
	rr, err := dns.NewRR(
		"_svc._tcp.x.example. 300 IN SRV 0 5 25565 auth.np.ac.playstation.net.")
	if err != nil {
		t.Fatal(err)
	}
	m.Answer = []dns.RR{rr}
	h.rememberSRVDirectTargets(m, client, "198.51.100.1")
	if h.isSRVDirectTarget("auth.np.ac.playstation.net", "198.51.100.2") {
		t.Fatal("SRV-direct leaked to another client")
	}
	// Relay ports sync: with extra ports disabled, 5223 is
	// unrelayable and its SRV target goes direct.
	h.SetRelayPorts([]int{80, 443})
	m2 := new(dns.Msg)
	rr2, err := dns.NewRR(
		"_xmpp._tcp.x.example. 300 IN SRV 0 5 5223 auth.np.ac.playstation.net.")
	if err != nil {
		t.Fatal(err)
	}
	m2.Answer = []dns.RR{rr2}
	h.rememberSRVDirectTargets(m2, client, "198.51.100.3")
	if !h.isSRVDirectTarget("auth.np.ac.playstation.net", "198.51.100.3") {
		t.Fatal("disabled relay port SRV target not direct")
	}
}
