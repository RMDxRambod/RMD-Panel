package upstream

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// round85Resolver is a fake upstream with a fully scripted
// reply, for answer shapes the answer{} helper in
// racer_test.go cannot express (QR=0, unrelated owners).
// UDP+TCP share the port where UDP bind is permitted; in
// sandboxes that refuse UDP sockets the pool's TCP retry
// (round 79) reaches the TCP listener alone.
func round85Resolver(t *testing.T, reply func(req *dns.Msg) *dns.Msg) string {
	t.Helper()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		if m := reply(req); m != nil {
			_ = w.WriteMsg(m)
		}
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	tcpSrv := &dns.Server{Listener: ln, Handler: handler}
	go func() { _ = tcpSrv.ActivateAndServe() }()
	t.Cleanup(func() { _ = tcpSrv.Shutdown() })
	if pc, err := net.ListenPacket("udp", ln.Addr().String()); err == nil {
		udpSrv := &dns.Server{PacketConn: pc, Handler: handler}
		go func() { _ = udpSrv.ActivateAndServe() }()
		t.Cleanup(func() { _ = udpSrv.Shutdown() })
	}
	return ln.Addr().String()
}

// round85Pool builds a pool whose first leg runs over TCP:
// these tests pin answer validation, not transport, and
// some sandboxes silently drop UDP loopback.
func round85Pool(addrs []string, racing bool) *UpstreamPool {
	p := NewUpstreamPool(addrs, 2*time.Second, racing, "")
	p.udpClient.Net = "tcp"
	return p
}

func round85Reply(req *dns.Msg, rrs ...string) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	for _, text := range rrs {
		rr, err := dns.NewRR(text)
		if err != nil {
			panic(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	return m
}

// Round 85: a reply with QR=0 is a query, not an answer.
// miekg's client correlates by transaction ID only, so the
// pool accepted it, the handler served it to the stub with
// QR=0 (which every stub discards) and the cache stored it
// for a full TTL. The question check must require a real
// response with the request's opcode, and the exchange must
// fall through to a healthy upstream.
func TestRound85QueryShapedReplyIsNotAnAnswer(t *testing.T) {
	bad := round85Resolver(t, func(req *dns.Msg) *dns.Msg {
		m := round85Reply(req, req.Question[0].Name+" 30 IN A 45.33.20.20")
		m.Response = false
		return m
	})
	good := round85Resolver(t, func(req *dns.Msg) *dns.Msg {
		return round85Reply(req, req.Question[0].Name+" 30 IN A 93.184.216.34")
	})
	p := round85Pool([]string{bad, good}, false)
	resp, _, _, err := p.Exchange(query(probeName))
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if !resp.Response {
		t.Fatal("served a QR=0 message as the answer")
	}
	if got := firstA(resp); got != "93.184.216.34" {
		t.Fatalf("answer = %q, want the healthy upstream's 93.184.216.34", got)
	}

	// Opcode mismatch is the same shape: a NOTIFY/UPDATE
	// framed packet is not the answer to a QUERY.
	req := query(probeName)
	notify := round85Reply(req, probeName+" 30 IN A 45.33.20.20")
	notify.Opcode = dns.OpcodeNotify
	if answersTheQuestion(req, notify) {
		t.Fatal("answersTheQuestion accepted an opcode-mismatched reply")
	}
}

// Round 85: 198.18.0.0/15 is the benchmarking / fake-IP
// range (Clash/sing-box fake-ip and some filtered resolvers
// answer with it). It is not a routable public address, and
// the relay's target guard already refuses to dial it, yet
// sinkholeAddr did not know it: a fast fake-IP answer won
// the race, entered the cache, and the console dialled a
// blackhole while a healthy upstream was still in flight.
// The same holds for the other non-routable IPv4 blocks.
func TestRound85FakeIPAnswerDoesNotWinRace(t *testing.T) {
	fast := round85Resolver(t, func(req *dns.Msg) *dns.Msg {
		return round85Reply(req, req.Question[0].Name+" 30 IN A 198.18.0.7")
	})
	slow := round85Resolver(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(60 * time.Millisecond)
		return round85Reply(req, req.Question[0].Name+" 30 IN A 93.184.216.34")
	})
	p := round85Pool([]string{fast, slow}, true)
	resp, _, _, err := p.Exchange(query(probeName))
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if got := firstA(resp); got != "93.184.216.34" {
		t.Fatalf("answer = %q, want the real 93.184.216.34 over the fake-IP 198.18.0.7", got)
	}
	for _, ip := range []string{
		"198.18.0.7", "198.19.255.1", "192.0.0.8",
		"224.0.0.1", "240.0.0.1", "255.255.255.255",
	} {
		if !sinkholeAddr(net.ParseIP(ip)) {
			t.Errorf("sinkholeAddr(%s) = false, want true (non-routable)", ip)
		}
	}
	if sinkholeAddr(net.ParseIP("93.184.216.34")) {
		t.Error("sinkholeAddr(93.184.216.34) = true, want false (public)")
	}
}

// Round 85: lookupAddrs collected every A/AAAA in the answer
// section regardless of owner. An upstream (or a spoofed
// reply that guessed ID+port) answering the relay's target
// lookup with an unrelated owner's address made the relay
// dial that address under the game's SNI/Host. Only records
// owned by the queried name or its in-answer CNAME chain
// may be dialled.
func TestRound85LookupIPIgnoresUnrelatedOwner(t *testing.T) {
	addr := round85Resolver(t, func(req *dns.Msg) *dns.Msg {
		if req.Question[0].Qtype == dns.TypeAAAA {
			return round85Reply(req)
		}
		return round85Reply(req, "other.example. 30 IN A 45.33.20.20")
	})
	p := round85Pool([]string{addr}, false)
	addrs, err := p.LookupIP(context.Background(), "auth.example.net")
	if err == nil && len(addrs) > 0 {
		t.Fatalf("LookupIP = %v, want no address from an unrelated owner", addrs)
	}
}

// The in-answer CNAME chain still resolves, and an unrelated
// record riding beside it is ignored, not dialled.
func TestRound85LookupIPFollowsInAnswerChainOnly(t *testing.T) {
	addr := round85Resolver(t, func(req *dns.Msg) *dns.Msg {
		if req.Question[0].Qtype == dns.TypeAAAA {
			return round85Reply(req)
		}
		return round85Reply(req,
			"auth.example.net. 30 IN CNAME edge.example.net.",
			"edge.example.net. 30 IN A 93.184.216.34",
			"other.example. 30 IN A 45.33.20.20",
		)
	})
	p := round85Pool([]string{addr}, false)
	addrs, err := p.LookupIP(context.Background(), "auth.example.net")
	if err != nil {
		t.Fatalf("LookupIP: %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "93.184.216.34" {
		t.Fatalf("LookupIP = %v, want only the chain target 93.184.216.34", addrs)
	}
}

// Round 85: LookupSRV accepted SRV records of any owner.
// The XMPP relay admission judges the target, but an SRV
// record belonging to another service must not become this
// service's endpoint list. A CNAME hop in the same answer
// is still followed.
func TestRound85LookupSRVOwnerCheck(t *testing.T) {
	addr := round85Resolver(t, func(req *dns.Msg) *dns.Msg {
		return round85Reply(req,
			"_other._tcp.example.net. 30 IN SRV 0 5 5222 evil.example.net.")
	})
	p := round85Pool([]string{addr}, false)
	srvs, err := p.LookupSRV(context.Background(), "xmpp-client", "tcp", "example.net")
	if err != nil {
		t.Fatalf("LookupSRV: %v", err)
	}
	if len(srvs) != 0 {
		t.Fatalf("LookupSRV = %v, want no records from an unrelated owner", srvs)
	}

	addr2 := round85Resolver(t, func(req *dns.Msg) *dns.Msg {
		return round85Reply(req,
			"_xmpp-client._tcp.example.net. 30 IN CNAME _xmpp._tcp.chat.example.net.",
			"_xmpp._tcp.chat.example.net. 30 IN SRV 0 5 5222 chat.example.net.")
	})
	p2 := round85Pool([]string{addr2}, false)
	srvs, err = p2.LookupSRV(context.Background(), "xmpp-client", "tcp", "example.net")
	if err != nil {
		t.Fatalf("LookupSRV chain: %v", err)
	}
	if len(srvs) != 1 || srvs[0].Target != "chat.example.net." {
		t.Fatalf("LookupSRV chain = %v, want the CNAME target's SRV", srvs)
	}
}
