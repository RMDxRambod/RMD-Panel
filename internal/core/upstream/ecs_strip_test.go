package upstream

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The client's own ECS must never reach an upstream: it identifies the
// client's network to every resolver in the pool, and the scoped answer it
// produces would be cached under a key with no subnet in it and served to
// everyone. Only the operator-configured subnet may leave.

func queryWithClientECS() *dns.Msg {
	m := query(probeName)
	m.SetEdns0(1232, true)
	m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("203.0.113.0"),
	})
	return m
}

func TestExchangeStripsClientECSWhenNoOperatorECS(t *testing.T) {
	res := newTestResolver(t, forName(probeName, answer{rcode: dns.RcodeSuccess, ip: "192.0.2.77"}), nil)
	p := newTestPool(t, []string{res.addr}, 2*time.Second, false, "")

	req := queryWithClientECS()
	if _, _, _, err := p.Exchange(req); err != nil {
		t.Fatalf("Exchange: %v", err)
	}

	if sn := res.subnet(); sn != nil {
		t.Errorf("upstream saw the client's ECS %s/%d, want none", sn.Address, sn.SourceNetmask)
	}
	// Stripping the option must not strip EDNS0 itself: the DO bit in that
	// OPT record is what the answer's DNSSEC records depend on.
	res.mu.Lock()
	sawEDNS := res.sawEDNS
	res.mu.Unlock()
	if !sawEDNS {
		t.Error("upstream saw no OPT record at all — ECS stripping took EDNS0 with it")
	}
	// The caller's message is not mutated: the handler still needs the
	// request as the client sent it to rebuild the reply.
	if !hasECS(req) {
		t.Error("Exchange mutated the caller's message, removing its ECS")
	}
}

func TestExchangeReplacesClientECSWithOperatorECS(t *testing.T) {
	res := newTestResolver(t, forName(probeName, answer{rcode: dns.RcodeSuccess, ip: "192.0.2.77"}), nil)
	p := newTestPool(t, []string{res.addr}, 2*time.Second, false, "")
	p.ecsClientIP = net.ParseIP("198.51.100.45")

	if _, _, _, err := p.Exchange(queryWithClientECS()); err != nil {
		t.Fatalf("Exchange: %v", err)
	}

	sn := res.subnet()
	if sn == nil {
		t.Fatal("upstream saw no ECS option, want the operator's")
	}
	if got := sn.Address.String(); got != "198.51.100.0" {
		t.Errorf("upstream saw ECS %s, want the operator's masked 198.51.100.0, not the client's 203.0.113.0", got)
	}
}

// stripECS removes only the subnet options: DO and unrelated options survive.
func TestStripECSKeepsDOAndOtherOptions(t *testing.T) {
	m := queryWithClientECS()
	m.IsEdns0().Option = append(m.IsEdns0().Option,
		&dns.EDNS0_NSID{Code: dns.EDNS0NSID},
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 2, SourceNetmask: 56, Address: net.ParseIP("2001:db8::")},
	)
	if !hasECS(m) {
		t.Fatal("hasECS missed a subnet option")
	}
	stripECS(m)
	if hasECS(m) {
		t.Error("stripECS left a subnet option behind")
	}
	opt := m.IsEdns0()
	if opt == nil || !opt.Do() {
		t.Error("stripECS took the OPT record or its DO bit with it")
	}
	if len(opt.Option) != 1 || opt.Option[0].Option() != dns.EDNS0NSID {
		t.Errorf("options after strip = %v, want only the NSID request", opt.Option)
	}
}

// prepareQuery is the whole ECS policy in one place, tested without a socket:
// strip the client's, attach only the operator's, never mutate the caller,
// and don't copy at all when there is nothing to do.
func TestPrepareQueryECSMatrix(t *testing.T) {
	p := &UpstreamPool{}

	plain := query(probeName)
	if got := p.prepareQuery(plain, nil); got != plain {
		t.Error("prepareQuery copied a query with no ECS to strip or attach")
	}

	client := queryWithClientECS()
	got := p.prepareQuery(client, nil)
	if hasECS(got) {
		t.Error("prepareQuery left the client's ECS in the upstream query")
	}
	if opt := got.IsEdns0(); opt == nil || !opt.Do() {
		t.Error("prepareQuery took the OPT record or its DO bit with the ECS")
	}
	if !hasECS(client) {
		t.Error("prepareQuery mutated the caller's message")
	}

	got = p.prepareQuery(queryWithClientECS(), net.ParseIP("198.51.100.45"))
	opt := got.IsEdns0()
	var subnets []*dns.EDNS0_SUBNET
	for _, o := range opt.Option {
		if sn, ok := o.(*dns.EDNS0_SUBNET); ok {
			subnets = append(subnets, sn)
		}
	}
	if len(subnets) != 1 || subnets[0].Address.String() != "198.51.100.0" {
		t.Errorf("upstream ECS = %v, want exactly the operator's masked 198.51.100.0", subnets)
	}
	if !opt.Do() {
		t.Error("attaching the operator ECS cleared the query's DO bit")
	}
}
