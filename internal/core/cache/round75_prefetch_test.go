package cache

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 75: a suspect refresh answer (NXDOMAIN here) must
// not replace the cached entry; it counts as a failed
// refresh and the old answer keeps serving.
func TestRound75PrefetchSuspectNotCached(t *testing.T) {
	c := NewCache(1024, 60, 3600)
	defer c.Close()
	c.SetRefresher(func(q dns.Question, _ Variant) (*dns.Msg, error) {
		m := new(dns.Msg)
		m.SetRcode(&dns.Msg{Question: []dns.Question{q}},
			dns.RcodeNameError)
		m.Question = []dns.Question{q}
		return m, nil
	})
	q, msg := answerFor("suspect.example")
	c.Put(q, msg)
	before := servedAddress(c, q)
	if before == "" {
		t.Fatal("seed entry not served")
	}
	backdate(t, c, q, 310*time.Second) // stale: triggers refresh
	if got, _ := c.Lookup(q); got == nil {
		t.Fatal("stale entry not served while refreshing")
	}
	waitFor(t, "suspect refresh counted failed", func() bool {
		_, _, failed, _ := c.PrefetchStats()
		return failed >= 1
	})
	if got := servedAddress(c, q); got != before {
		t.Fatalf("suspect refresh replaced entry: %q, want %q",
			got, before)
	}
}
