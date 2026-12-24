package service

import (
	"fmt"
	"testing"
)

func TestPortalTrackerTokenBucketBlocksAndSuccessClears(t *testing.T) {
	tr := NewPortalAttemptTracker()
	ip, token := "203.0.113.9", "sub-token"
	for i := 0; i < PortalMaxFailuresPerToken-1; i++ {
		tr.RecordFailure(ip, token, PortalScopeRegister)
		if tr.Blocked(ip, token, PortalScopeRegister) {
			t.Fatalf("blocked after %d failures, cap is %d", i+1, PortalMaxFailuresPerToken)
		}
	}
	tr.RecordFailure(ip, token, PortalScopeRegister)
	if !tr.Blocked(ip, token, PortalScopeRegister) {
		t.Fatal("not blocked at the per-token cap")
	}
	// A different source has its own bucket: knowing the victim's token
	// must not let an attacker lock the victim out.
	if tr.Blocked("203.0.113.10", token, PortalScopeRegister) {
		t.Fatal("blocked a different source for the same token")
	}
	// A successful read proves only the token; it must not reset the
	// register-secret guessing budget.
	tr.RecordSuccess(ip, token, PortalScopeRead)
	if !tr.Blocked(ip, token, PortalScopeRegister) {
		t.Fatal("read success cleared the register bucket")
	}
	// A successful registration clears its own bucket.
	tr.RecordSuccess(ip, token, PortalScopeRegister)
	if tr.Blocked(ip, token, PortalScopeRegister) {
		t.Fatal("register success did not clear the register bucket")
	}
}

func TestPortalTrackerFoldsIPv6To64(t *testing.T) {
	tr := NewPortalAttemptTracker()
	token := "sub-token"
	for i := 0; i < PortalMaxFailuresPerToken; i++ {
		// Rotate the low 64 bits: still one bucket.
		tr.RecordFailure(fmt.Sprintf("2001:db8:1:2::%x", i+1), token, PortalScopeRegister)
	}
	if !tr.Blocked("2001:db8:1:2:ffff::1", token, PortalScopeRegister) {
		t.Fatal("IPv6 rotation inside one /64 escaped the per-token bucket")
	}
	if tr.Blocked("2001:db8:1:3::1", token, PortalScopeRegister) {
		t.Fatal("a different /64 was blocked")
	}
}

func TestPortalTrackerSourceBucketCapsEnumeration(t *testing.T) {
	tr := NewPortalAttemptTracker()
	ip := "203.0.113.9"
	// Failures spread across many tokens never hit a per-token cap,
	// but the shared source bucket still stops enumeration.
	for i := 0; i < PortalMaxFailuresPerSource; i++ {
		tr.RecordFailure(ip, fmt.Sprintf("guess-%d", i), PortalScopeRead)
	}
	if !tr.Blocked(ip, "yet-another-guess", PortalScopeRead) {
		t.Fatal("source bucket did not cap cross-token enumeration")
	}
	// Successes do not refund the source bucket.
	tr.RecordSuccess(ip, "guess-0", PortalScopeRead)
	if !tr.Blocked(ip, "yet-another-guess", PortalScopeRead) {
		t.Fatal("a success refunded the source enumeration budget")
	}
	if tr.Blocked("203.0.113.10", "yet-another-guess", PortalScopeRead) {
		t.Fatal("source cap leaked to a different source")
	}
}
