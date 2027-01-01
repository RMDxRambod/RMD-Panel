package upstream

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 83: consensus-negative metadata. Only two distinct
// upstreams agreeing on the same negative class, with an
// SOA, may be cached (30-60s, handler/cache gate); a single
// suspect answer or a disagreement never is.

func r83Server(t *testing.T, reply func(r *dns.Msg) *dns.Msg) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("UDP loopback unavailable: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(
		func(w dns.ResponseWriter, r *dns.Msg) {
			_ = w.WriteMsg(reply(r))
		})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	probe := new(dns.Msg)
	probe.SetQuestion("probe.example.net.", dns.TypeA)
	client := &dns.Client{Net: "udp", Timeout: 300 * time.Millisecond}
	if _, _, err := client.Exchange(probe, pc.LocalAddr().String()); err != nil {
		t.Skipf("UDP loopback datagrams dropped: %v", err)
	}
	return pc.LocalAddr().String()
}

func r83Negative(rcode int, withSOA bool) func(*dns.Msg) *dns.Msg {
	return func(r *dns.Msg) *dns.Msg {
		resp := new(dns.Msg)
		resp.SetRcode(r, rcode)
		resp.RecursionAvailable = true
		if withSOA {
			soa, _ := dns.NewRR("example.net. 3600 IN SOA ns1.example.net. host.example.net. 1 7200 900 1209600 3600")
			resp.Ns = append(resp.Ns, soa)
		}
		return resp
	}
}

func r83RealA(r *dns.Msg) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.RecursionAvailable = true
	rr, _ := dns.NewRR("gone.example.net. 60 IN A 45.33.20.20")
	resp.Answer = append(resp.Answer, rr)
	return resp
}

func r83Query(t *testing.T, pool *UpstreamPool) (*dns.Msg, ExchangeMeta) {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion("gone.example.net.", dns.TypeA)
	resp, _, _, meta, err := pool.ExchangeWithMeta(q)
	if err != nil {
		t.Fatal(err)
	}
	return resp, meta
}

func TestRound83ConsensusNegativeMeta(t *testing.T) {
	nxSOA := func() string {
		return r83Server(t, r83Negative(dns.RcodeNameError, true))
	}

	// Two NXDOMAIN+SOA: consensus.
	pool := NewUpstreamPool([]string{nxSOA(), nxSOA()},
		2*time.Second, true, "")
	resp, meta := r83Query(t, pool)
	if resp.Rcode != dns.RcodeNameError || !meta.ConsensusNegative ||
		meta.NegativeVotes != 2 {
		t.Fatalf("2x NXDOMAIN+SOA: rcode=%d meta=%+v", resp.Rcode, meta)
	}

	// Single upstream: never consensus.
	pool = NewUpstreamPool([]string{nxSOA()}, 2*time.Second, false, "")
	_, meta = r83Query(t, pool)
	if meta.ConsensusNegative || meta.NegativeVotes != 1 {
		t.Fatalf("1x NXDOMAIN: meta=%+v", meta)
	}

	// NXDOMAIN vs real answer: the real answer wins.
	pool = NewUpstreamPool(
		[]string{nxSOA(), r83Server(t, r83RealA)},
		2*time.Second, true, "")
	resp, meta = r83Query(t, pool)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 ||
		meta.ConsensusNegative {
		t.Fatalf("NXDOMAIN vs real: rcode=%d answers=%d meta=%+v",
			resp.Rcode, len(resp.Answer), meta)
	}

	// NXDOMAIN + NODATA is disagreement, not consensus.
	pool = NewUpstreamPool([]string{
		nxSOA(),
		r83Server(t, r83Negative(dns.RcodeSuccess, true)),
	}, 2*time.Second, true, "")
	_, meta = r83Query(t, pool)
	if meta.ConsensusNegative {
		t.Fatalf("NXDOMAIN+NODATA claimed consensus: %+v", meta)
	}

	// Two NXDOMAIN without SOA: no authority, no cache.
	pool = NewUpstreamPool([]string{
		r83Server(t, r83Negative(dns.RcodeNameError, false)),
		r83Server(t, r83Negative(dns.RcodeNameError, false)),
	}, 2*time.Second, true, "")
	_, meta = r83Query(t, pool)
	if meta.ConsensusNegative || meta.NegativeVotes != 2 {
		t.Fatalf("2x NXDOMAIN no SOA: meta=%+v", meta)
	}

	// Sequential path counts the same votes.
	pool = NewUpstreamPool([]string{nxSOA(), nxSOA()},
		2*time.Second, false, "")
	_, meta = r83Query(t, pool)
	if !meta.ConsensusNegative || meta.NegativeVotes != 2 {
		t.Fatalf("sequential 2x NXDOMAIN+SOA: meta=%+v", meta)
	}
}

// Direct meta logic (runs even where UDP loopback is
// dropped and the network test above skips).
func TestRound83ConsensusMetaLogic(t *testing.T) {
	nx := r83Negative(dns.RcodeNameError, true)(
		func() *dns.Msg {
			q := new(dns.Msg)
			q.SetQuestion("gone.example.net.", dns.TypeA)
			return q
		}())
	if m := consensusMeta(nx, map[string]int{"nxdomain": 1}); m.ConsensusNegative {
		t.Fatal("single vote claimed consensus")
	}
	if m := consensusMeta(nx, map[string]int{"nxdomain": 2}); !m.ConsensusNegative ||
		m.NegativeVotes != 2 {
		t.Fatalf("two votes: %+v", m)
	}
	if m := consensusMeta(nx, map[string]int{"nodata": 2}); m.ConsensusNegative {
		t.Fatal("cross-class votes claimed consensus")
	}
	nxNoSOA := r83Negative(dns.RcodeNameError, false)(
		func() *dns.Msg {
			q := new(dns.Msg)
			q.SetQuestion("gone.example.net.", dns.TypeA)
			return q
		}())
	if m := consensusMeta(nxNoSOA, map[string]int{"nxdomain": 3}); m.ConsensusNegative {
		t.Fatal("no-SOA negative claimed consensus")
	}
	if negativeClass(nx) != "nxdomain" {
		t.Fatal("negativeClass NXDOMAIN")
	}
}
