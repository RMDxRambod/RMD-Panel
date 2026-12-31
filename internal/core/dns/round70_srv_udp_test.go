package dns

import (
	"testing"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
)

// Round 70: relay ports are TCP ports. A _udp SRV on 3478
// (now a bound TCP relay port) must still learn its target
// direct, or the client's UDP STUN goes to the node IP where
// nothing listens. A _tcp SRV on a relay port stays proxied.
func TestRound70UDPSRVTargetLearnsDirect(t *testing.T) {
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
	h.rememberSRVDirectTargets(mk(
		"_stun._udp.x.example. 300 IN SRV 0 5 3478 auth.np.ac.playstation.net."),
		client, "198.51.100.1")
	if !h.isSRVDirectTarget("auth.np.ac.playstation.net", "198.51.100.1") {
		t.Fatal("UDP SRV target on TCP relay port not learned direct")
	}
	h.rememberSRVDirectTargets(mk(
		"_xmpp._tcp.x.example. 300 IN SRV 0 5 5223 auth.np.ac.playstation.net."),
		client, "198.51.100.2")
	if h.isSRVDirectTarget("auth.np.ac.playstation.net", "198.51.100.2") {
		t.Fatal("TCP SRV target on relay port wrongly learned direct")
	}
}
