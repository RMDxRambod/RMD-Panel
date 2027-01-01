package upstream

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 86 (3): upstream attempts never carry the client's
// transaction ID; the answer handed back carries it again.
func TestRound86UpstreamAttemptRandomID(t *testing.T) {
	var mu sync.Mutex
	var seen []uint16
	// TCP-only upstream: the UDP attempt fails (sandbox
	// blocks UDP anyway) and the TCP retry answers — that
	// retry is one of the paths that must carry a fresh ID.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(
		func(w dns.ResponseWriter, r *dns.Msg) {
			mu.Lock()
			seen = append(seen, r.Id)
			mu.Unlock()
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.RecursionAvailable = true
			rr, _ := dns.NewRR("example.net. 60 IN A 45.33.20.20")
			resp.Answer = append(resp.Answer, rr)
			_ = w.WriteMsg(resp)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	addr := ln.Addr().String()
	pool := NewUpstreamPool([]string{addr}, 2*time.Second, false, "")

	const clientID = 0x4242
	for i := 0; i < 4; i++ {
		q := new(dns.Msg)
		q.SetQuestion("example.net.", dns.TypeA)
		q.Id = clientID
		resp, _, _, err := pool.Exchange(q)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Id != clientID {
			t.Fatalf("answer ID = %#x, want client's %#x restored", resp.Id, clientID)
		}
		if q.Id != clientID {
			t.Fatal("caller's query ID mutated")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	attempts := seen
	if len(attempts) != 4 {
		t.Fatalf("upstream saw %d attempts, want 4", len(attempts))
	}
	distinct := map[uint16]bool{}
	for _, id := range attempts {
		if id == clientID {
			t.Fatal("upstream attempt carried the client's transaction ID")
		}
		distinct[id] = true
	}
	if len(distinct) < 2 {
		t.Fatalf("attempt IDs not independent: %v", attempts)
	}
}

// attemptQuery copies: mutating the attempt never touches
// the caller's message.
func TestRound86AttemptQueryCopy(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.net.", dns.TypeA)
	q.Id = 7
	a := attemptQuery(q)
	if a == q || a.Id == q.Id {
		t.Fatalf("attempt = %p id %d, want copy with fresh ID", a, a.Id)
	}
	a.Question[0].Name = "other.example.net."
	if q.Question[0].Name != "example.net." {
		t.Fatal("attempt shares question slice with caller")
	}
}
