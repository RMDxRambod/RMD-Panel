package service

import "testing"

// Round 60: a successful low-privilege login must not clear
// another account's failures from the same address.
func TestRound60ScopedLoginKeys(t *testing.T) {
	tr := NewLoginAttemptTracker()
	admin := "admin\x00198.51.100.7\x00admin"
	reseller := "reseller\x00198.51.100.7\x00shop"
	tr.RecordFailure(admin)
	tr.RecordFailure(admin)
	tr.RecordSuccess(reseller)
	tr.RecordFailure(admin)
	if !tr.IsBlocked(admin) {
		t.Fatal("admin key not blocked after 3 failures")
	}
	if tr.IsBlocked(reseller) {
		t.Fatal("reseller key blocked by admin failures")
	}
	if !tr.Reset("198.51.100.7") || tr.IsBlocked(admin) {
		t.Fatal("operator unlock by address did not clear scoped keys")
	}
}
