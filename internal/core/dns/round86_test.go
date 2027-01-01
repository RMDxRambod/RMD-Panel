package dns

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
	"whiteprivatedns/internal/database"
)

// round86Access: anonymous allow_all source; quota is the
// tenant cap, reported for a nil client exactly as the
// node's tenantAccess does.
type round86Access struct{ capExceeded bool }

func (a *round86Access) IsIPAllowed(string) (*database.Client, bool) { return nil, true }
func (a *round86Access) IsAllowAll() bool                            { return true }
func (a *round86Access) QuotaExceeded(c *database.Client) bool {
	return c == nil && a.capExceeded
}

// Round 86 (2): anonymous allow_all traffic answers to the
// tenant cap — proxied names degrade to direct-only (never
// the node IP, never REFUSED) while the cap is spent.
func TestRound86AnonymousTenantCapDirectOnly(t *testing.T) {
	c := cache.NewCache(1000, 60, 3600)
	defer c.Close()
	m := matcher.NewMatcher()
	u := upstream.NewUpstreamPool([]string{"127.0.0.1:9"}, 300*time.Millisecond, false, "")
	access := &round86Access{capExceeded: true}
	h := NewHandler(access, c, m, u, nil, "198.51.100.1")

	req := new(dns.Msg)
	req.SetQuestion("playvalorant.com.", dns.TypeA)
	resp := h.ProcessQuery(req, "203.0.113.60", "TCP")
	if resp == nil || resp.Rcode == dns.RcodeRefused {
		t.Fatalf("anonymous over-cap query = %v, want direct-only", resp)
	}
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.String() == "198.51.100.1" {
			t.Fatalf("anonymous over-cap answer carried node IP %v; tenant cap not enforced", a.A)
		}
	}

	// Cap clear: the same anonymous query proxies (node IP).
	access.capExceeded = false
	resp = h.ProcessQuery(req, "203.0.113.60", "TCP")
	found := false
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.String() == "198.51.100.1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("anonymous under-cap answer = %v, want node IP", resp.Answer)
	}
}
