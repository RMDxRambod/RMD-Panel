package dns

import (
	"testing"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/matcher"
)

// Round 79: a replacement handler inherits the confirmed
// public IP, the bound relay-port set and the rate limiter
// itself (buckets included) at an unchanged rate; a changed
// rate installs a fresh limiter.
func TestRound79InheritRuntimeFrom(t *testing.T) {
	prev := &Handler{}
	prev.plain.Store(&PlainActivityTracker{})
	prev.SetPublicIP("198.51.100.7")
	prev.SetRelayPorts([]int{443, 8443})
	prev.SetRateLimit(50)
	// Drain some bucket state so inheritance is observable
	// beyond the qps number.
	for range 10 {
		prev.limiter.Load().allow("203.0.113.1")
	}

	next := &Handler{}
	next.plain.Store(&PlainActivityTracker{})
	next.SetPublicIP("192.0.2.1") // stale config value
	next.SetRateLimit(200)        // constructor default
	next.InheritRuntimeFrom(prev, 50)

	if got := next.PublicIP(); got != "198.51.100.7" {
		t.Fatalf("public IP = %q, want inherited 198.51.100.7", got)
	}
	if got := next.RelayPorts(); len(got) != 2 ||
		got[0] != 443 || got[1] != 8443 {
		t.Fatalf("relay ports = %v, want inherited [443 8443]", got)
	}
	if next.limiter.Load() != prev.limiter.Load() {
		t.Fatal("limiter not inherited at unchanged rate: buckets reset")
	}
	if next.RateLimitQPS() != 50 {
		t.Fatalf("rate limit = %d, want 50", next.RateLimitQPS())
	}

	// Changed rate: fresh limiter at the new rate, but the
	// public IP and relay ports still inherit.
	changed := &Handler{}
	changed.plain.Store(&PlainActivityTracker{})
	changed.InheritRuntimeFrom(prev, 25)
	if changed.limiter.Load() == prev.limiter.Load() {
		t.Fatal("changed rate kept the old limiter")
	}
	if changed.RateLimitQPS() != 25 {
		t.Fatalf("changed rate = %d, want 25", changed.RateLimitQPS())
	}
	if changed.PublicIP() != "198.51.100.7" ||
		len(changed.RelayPorts()) != 2 {
		t.Fatal("changed-rate replacement lost IP/relay inheritance")
	}

	// An installed EMPTY relay set (nothing bound) inherits
	// as empty, never as the standard set.
	prev.SetRelayPorts(nil)
	empty := &Handler{}
	empty.plain.Store(&PlainActivityTracker{})
	empty.InheritRuntimeFrom(prev, 50)
	if got := empty.RelayPorts(); got == nil || len(got) != 0 {
		t.Fatalf("empty relay set inherited as %v, want empty non-nil", got)
	}
}

// Round 79: the mixed public+private suspect fallback loses
// its private address before reaching the client -- except
// under Custom Direct, where the operator pointed the name
// direct precisely because it resolves privately.
func TestRound79StripSuspectSinkholesCustomDirectExempt(t *testing.T) {
	mk := func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("mixed.example.", dns.TypeA)
		for _, ip := range []string{"192.168.1.50", "203.0.113.9"} {
			rr, err := dns.NewRR("mixed.example. 30 IN A " + ip)
			if err != nil {
				t.Fatal(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		return m
	}

	served := mk()
	stripSuspectSinkholes(served, "Direct")
	if len(served.Answer) != 1 {
		t.Fatalf("private address reached the client: %v", served.Answer)
	}
	if a, ok := served.Answer[0].(*dns.A); !ok ||
		a.A.String() != "203.0.113.9" {
		t.Fatalf("wrong address kept: %v", served.Answer)
	}

	custom := mk()
	stripSuspectSinkholes(custom, matcher.RuleCustomDirect)
	if len(custom.Answer) != 2 {
		t.Fatalf("custom-direct answer touched: %v", custom.Answer)
	}
}
