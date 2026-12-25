package service

import (
	"fmt"
	"testing"
)

// Round 9 item 12: a distributed flood cannot evict live entries
// or rotate fresh keys past the cap — untracked addresses fail
// closed once overflow is sustained, tracked ones keep their own
// verdict, and the map never exceeds the cap.
func TestRound9LoginTrackerDistributedFlood(t *testing.T) {
	tr := NewLoginAttemptTracker()
	tr.maxTracked = 10
	// Victim with a partial lockout (2 of 3).
	tr.RecordFailure("198.51.100.7")
	tr.RecordFailure("198.51.100.7")
	for i := 0; i < 200; i++ {
		tr.RecordFailure(fmt.Sprintf("2001:db8:1:%x::1", i+1))
	}
	if got := len(tr.attempts); got > 10 {
		t.Fatalf("tracked %d keys, cap is 10", got)
	}
	if _, ok := tr.attempts["198.51.100.7"]; !ok {
		t.Fatal("partial lockout was evicted by the flood")
	}
	if !tr.IsBlocked("203.0.113.99") {
		t.Fatal("untracked address not blocked after sustained overflow")
	}
	// The tracked victim is judged on its own failures only.
	if tr.IsBlocked("198.51.100.7") {
		t.Fatal("tracked address blocked by overflow, want own verdict")
	}
	tr.RecordFailure("198.51.100.7")
	if !tr.IsBlocked("198.51.100.7") {
		t.Fatal("third failure did not lock the tracked address")
	}
}

func TestRound9PortalTrackerDistributedFlood(t *testing.T) {
	tr := NewPortalAttemptTracker()
	tr.maxTracked = 20
	for i := 0; i < 500; i++ {
		tr.RecordFailure(fmt.Sprintf("2001:db8:2:%x::1", i+1), "guess", PortalScopeRead)
	}
	if got := len(tr.failures); got > 20 {
		t.Fatalf("tracked %d keys, cap is 20", got)
	}
	if !tr.Blocked("203.0.113.99", "guess", PortalScopeRead) {
		t.Fatal("untracked source not blocked after sustained overflow")
	}
}
