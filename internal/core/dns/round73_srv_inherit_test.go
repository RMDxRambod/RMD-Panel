package dns

import (
	"testing"
	"time"
)

// Round 73: SRV-direct learning survives a handler rebuild
// (config apply), expired entries do not.
func TestRound73SRVInherit(t *testing.T) {
	prev := &Handler{srvDirect: map[string]time.Time{
		"auth.example|198.51.100.1": time.Now().Add(time.Minute),
		"old.example|198.51.100.1":  time.Now().Add(-time.Minute),
	}}
	h := &Handler{}
	h.InheritSRVDirectFrom(prev)
	if !h.isSRVDirectTarget("auth.example", "198.51.100.1") {
		t.Fatal("unexpired SRV-direct entry not inherited")
	}
	if h.isSRVDirectTarget("old.example", "198.51.100.1") {
		t.Fatal("expired SRV-direct entry inherited")
	}
	h.InheritSRVDirectFrom(nil)
	h.InheritSRVDirectFrom(h)
}
