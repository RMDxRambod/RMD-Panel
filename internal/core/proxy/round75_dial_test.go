package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

// Round 75: when every dialed address fails, the cached
// target is invalidated, resolved fresh, and dialed once
// more; a second failure gives up without looping.
func TestRound75DialCandidateInvalidatesAndRetriesOnce(t *testing.T) {
	s := &Server{guard: newTargetGuard()}
	lookups := 0
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		lookups++
		if lookups == 1 {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.35")}, nil
	}
	var invalidated []string
	invalidate := func(host string) { invalidated = append(invalidated, host) }
	dials := 0
	dial := func(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error) {
		dials++
		if dials == 1 {
			return nil, errors.New("connection refused")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	conn, err := s.dialCandidate(context.Background(),
		"example.com", 443, lookup, invalidate, dial)
	if err != nil || conn == nil {
		t.Fatalf("dialCandidate = (%v, %v), want retried conn", conn, err)
	}
	_ = conn.Close()
	if lookups != 2 || dials != 2 {
		t.Fatalf("lookups=%d dials=%d, want 2/2", lookups, dials)
	}
	if len(invalidated) != 1 || invalidated[0] != "example.com" {
		t.Fatalf("invalidated = %v, want [example.com]", invalidated)
	}

	// Second dial failure: exactly one retry, then nil.
	lookups, dials = 0, 0
	invalidated = nil
	alwaysFail := func(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error) {
		dials++
		return nil, errors.New("connection refused")
	}
	conn, err = s.dialCandidate(context.Background(),
		"example.com", 443, lookup, invalidate, alwaysFail)
	if conn != nil || err != nil {
		t.Fatalf("dialCandidate = (%v, %v), want (nil, nil)", conn, err)
	}
	if lookups != 2 || dials != 2 || len(invalidated) != 1 {
		t.Fatalf("lookups=%d dials=%d invalidated=%v, want 2/2/1",
			lookups, dials, invalidated)
	}
}
