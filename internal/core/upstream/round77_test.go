package upstream

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 77: ecs_client_ip is the SUBSCRIBER subnet. It rides
// client-facing exchanges (a direct name's CDN answer is
// placed near the subscriber who connects directly), but
// the relay's own target lookup must not advertise it: the
// node dials that target, and subscriber-placed edges made
// the relay dial across the continent.
func TestRound77RelayLookupSendsNoECS(t *testing.T) {
	// Some sandboxes block UDP loopback entirely (the
	// pre-existing ECS socket tests time out there too);
	// skip rather than report a false failure. CI runs it.
	pc, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Skipf("UDP loopback unavailable: %v", err)
	}
	_ = pc.SetDeadline(time.Now().Add(time.Second))
	if _, err := pc.WriteToUDP([]byte("x"),
		pc.LocalAddr().(*net.UDPAddr)); err != nil {
		_ = pc.Close()
		t.Skipf("UDP loopback unavailable: %v", err)
	}
	buf := make([]byte, 1)
	if _, _, err := pc.ReadFromUDP(buf); err != nil {
		_ = pc.Close()
		t.Skipf("UDP loopback unavailable: %v", err)
	}
	_ = pc.Close()

	res := newTestResolver(t,
		always(answer{rcode: dns.RcodeSuccess, ip: "192.0.2.77"}), nil)
	p := newTestPool(t, []string{res.addr}, 2*time.Second, false, "")
	p.ecsClientIP = net.ParseIP("198.51.100.45")

	addrs, err := p.LookupIP(context.Background(),
		"auth.np.ac.playstation.net")
	if err != nil || len(addrs) == 0 {
		t.Fatalf("LookupIP = %v, %v", addrs, err)
	}
	if sn := res.subnet(); sn != nil {
		t.Fatalf("relay lookup advertised ECS %s, want none",
			sn.Address)
	}

	// The client-facing exchange still carries it.
	if _, _, _, err := p.Exchange(query(probeName)); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	sn := res.subnet()
	if sn == nil || sn.Address.String() != "198.51.100.0" {
		t.Fatalf("client-facing ECS = %v, want 198.51.100.0", sn)
	}
}

// Round 77: a filtered upstream's empty SRV answer is
// suspect like filtered A NODATA -- held as fallback, never
// cached -- while a real SRV or CNAME-only answer is not.
func TestRound77SuspectSRVNODATA(t *testing.T) {
	mk := func(rrs ...string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("_xmpp-client._tcp.example.net.", dns.TypeSRV)
		m.Response = true
		for _, s := range rrs {
			rr, err := dns.NewRR(s)
			if err != nil {
				t.Fatal(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		return m
	}
	if !suspectAnswer(mk()) {
		t.Fatal("empty SRV NOERROR must be suspect")
	}
	if suspectAnswer(mk(
		"_xmpp-client._tcp.example.net. 300 IN SRV 0 5 5223 chat.example.net.")) {
		t.Fatal("real SRV answer must not be suspect")
	}
	if suspectAnswer(mk(
		"_xmpp-client._tcp.example.net. 300 IN CNAME chat.example.net.")) {
		t.Fatal("CNAME-only SRV answer must not be suspect")
	}
}
