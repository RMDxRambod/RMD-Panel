package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

// Round 86 (2): an established ANONYMOUS relay is severed
// when the tenant cap is spent (QuotaExceeded(nil)), not
// only named-client relays.
func TestRound86AnonymousRelaySeveredOnTenantCap(t *testing.T) {
	access := &round83Access{client: nil, allowed: true, quota: false}
	e := &relayEntry{
		tenantKey: "t1", clientIP: "203.0.113.5",
		hostname: "game.example.net", clientID: "",
		access: access, meter: access,
		publicDomainAllowed: func(string) bool { return true },
	}
	s := &Server{}
	if !s.stillAllowed(e) {
		t.Fatal("anonymous relay severed while cap had room")
	}
	access.quota = true
	if s.stillAllowed(e) {
		t.Fatal("anonymous relay survived spent tenant cap")
	}
}

// Round 86 (8): a fresh resolve naming only the addresses
// that just failed is not dialled a second time; a fresh
// address still earns the retry.
func TestRound86DialCandidateSkipsIdenticalFreshSet(t *testing.T) {
	s := &Server{guard: newTargetGuard()}
	dead := []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("93.184.216.35"),
	}
	lookups, dials := 0, 0
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		lookups++
		if lookups == 1 {
			return dead, nil
		}
		// Same set, reversed order.
		return []netip.Addr{dead[1], dead[0]}, nil
	}
	dial := func(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error) {
		dials++
		return nil, errors.New("connection refused")
	}
	conn, err := s.dialCandidate(context.Background(),
		"example.com", 443, lookup, func(string) {}, dial)
	if conn != nil || err != nil {
		t.Fatalf("dialCandidate = (%v, %v), want (nil, nil)", conn, err)
	}
	if lookups != 2 || dials != 1 {
		t.Fatalf("lookups=%d dials=%d, want 2/1 (no re-dial of dead set)", lookups, dials)
	}

	// Fresh set with a new address: retry happens.
	lookups, dials = 0, 0
	lookup2 := func(ctx context.Context, host string) ([]netip.Addr, error) {
		lookups++
		if lookups == 1 {
			return dead, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.36")}, nil
	}
	conn, err = s.dialCandidate(context.Background(),
		"example.com", 443, lookup2, func(string) {}, dial)
	if conn != nil || err != nil {
		t.Fatalf("dialCandidate = (%v, %v), want (nil, nil)", conn, err)
	}
	if dials != 2 {
		t.Fatalf("dials=%d, want 2 when fresh set has a new address", dials)
	}
}
