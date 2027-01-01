package cache

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 85: a refresh that keeps failing was retried on
// EVERY lookup inside the prefetch/stale window. The
// single-flight set only coalesces concurrent refreshes,
// so sequential queries for one hot name whose upstream is
// down (or whose refreshed answer is suspect, e.g. a
// consensus-negative NXDOMAIN the refresher always rejects)
// each fired a fresh background upstream exchange — the
// cache amplified instead of absorbing. A failed refresh
// must back off before the next attempt.
func TestRound85FailedRefreshBacksOff(t *testing.T) {
	c := NewCache(1024, 1, 3600)
	defer c.Close()
	var calls atomic.Int64
	c.SetRefresher(func(q dns.Question, v Variant) (*dns.Msg, error) {
		calls.Add(1)
		return nil, errors.New("upstream down")
	})
	q := dns.Question{Name: "hot.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	m := new(dns.Msg)
	m.Question = []dns.Question{q}
	rr, err := dns.NewRR(fmt.Sprintf("%s 2 IN A 93.184.216.34", q.Name))
	if err != nil {
		t.Fatal(err)
	}
	m.Answer = []dns.RR{rr}
	c.Put(q, m)

	// Enter the prefetch window (last half of a 2s life).
	time.Sleep(1100 * time.Millisecond)
	if got, _ := c.Lookup(q); got == nil {
		t.Fatal("entry should still serve inside its life")
	}
	waitFor(t, "first refresh attempt", func() bool { return calls.Load() >= 1 })
	// Give the failed refresh time to release its flight.
	time.Sleep(50 * time.Millisecond)
	for range 5 {
		if got, _ := c.Lookup(q); got == nil {
			t.Fatal("entry should still serve while refresh fails")
		}
	}
	time.Sleep(100 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("refresh attempts after repeated lookups = %d, want 1 (failure backoff)", got)
	}
}

// Round 85: rebuildForRequest never stamped QR/opcode, so a
// stored message that arrived QR=0 (accepted by the pool
// before the round-85 question check, or handed to Put by
// another caller) was served to stubs as a query, which
// they discard. The rebuilt reply is a response to this
// request by construction.
func TestRound85LookupRequestStampsResponse(t *testing.T) {
	c := NewCache(1024, 60, 3600)
	defer c.Close()
	q, msg := answerFor("qr.example")
	msg.Response = false
	msg.Opcode = dns.OpcodeNotify
	c.Put(q, msg)

	req := new(dns.Msg)
	req.SetQuestion(q.Name, q.Qtype)
	resp, _ := c.LookupRequest(req)
	if resp == nil {
		t.Fatal("cache miss for stored entry")
	}
	if !resp.Response {
		t.Fatal("LookupRequest served QR=0")
	}
	if resp.Opcode != dns.OpcodeQuery {
		t.Fatalf("LookupRequest opcode = %d, want QUERY", resp.Opcode)
	}
}
