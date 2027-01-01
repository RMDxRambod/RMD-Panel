package service

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 83: the plain-only last-seen index behind the
// per-account client-usage summary. A newer DoT query must
// not hide the last plain (UDP/TCP) one, and the action
// rides along.
func TestRound83LastPlainSeenFor(t *testing.T) {
	s := NewStatsService(nil, nil, nil)
	defer s.Close()
	base := time.Now().Add(-time.Minute)
	s.PushQueryLog(database.QueryLogItem{
		Timestamp: base, ClientIP: "198.51.100.7",
		AccountName: "buyer1", Protocol: "UDP", Action: "PROXY",
	})
	s.PushQueryLog(database.QueryLogItem{
		Timestamp: base.Add(30 * time.Second), ClientIP: "198.51.100.7",
		AccountName: "buyer1", Protocol: "DoT", Action: "DIRECT",
	})
	plain, ok := s.LastPlainSeenFor("buyer1", []string{"198.51.100.7"})
	if !ok || plain.Protocol != "UDP" || plain.Action != "PROXY" ||
		!plain.At.Equal(base) {
		t.Fatalf("last plain = %+v ok=%v", plain, ok)
	}
	any, ok := s.LastSeenFor("buyer1", []string{"198.51.100.7"})
	if !ok || any.Protocol != "DoT" || any.Action != "DIRECT" {
		t.Fatalf("last any = %+v ok=%v", any, ok)
	}
	if _, ok := s.LastPlainSeenFor("buyer1", []string{"203.0.113.99"}); ok {
		t.Fatal("plain account match leaked across addresses")
	}
}
