package service

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// 1.0.69: the DNS connection test's last-seen evidence.
func TestLastSeenForIPAndAccount(t *testing.T) {
	s := NewStatsService(nil, nil, nil)
	defer s.Close()
	at := time.Now().Add(-time.Minute)
	s.PushQueryLog(database.QueryLogItem{
		Timestamp: at, ClientIP: "198.51.100.7", AccountName: "buyer1",
		Protocol: "DoT", Domain: "game.example",
	})
	got, ok := s.LastSeenFor("buyer1", []string{"198.51.100.7"})
	if !ok || got.Protocol != "DoT" || got.ClientIP != "198.51.100.7" {
		t.Fatalf("last seen = %+v ok=%v", got, ok)
	}
	// A same-named account from an unregistered address must not
	// be attributed to this subscriber.
	if _, ok := s.LastSeenFor("buyer1", []string{"203.0.113.99"}); ok {
		t.Fatal("account match leaked across addresses")
	}
	// Public (allow-all placeholder) is never an account match.
	s.PushQueryLog(database.QueryLogItem{Timestamp: time.Now(), ClientIP: "192.0.2.1", AccountName: "Public", Protocol: "UDP"})
	if _, ok := s.LastSeenFor("Public", []string{"203.0.113.99"}); ok {
		t.Fatal("Public placeholder matched as an account")
	}
}

func TestValidateCertificateLeafStatuses(t *testing.T) {
	if got := ValidateCertificateLeaf(nil, "dns.panel.ir", time.Now()); got != CertStatusMissing {
		t.Fatalf("nil leaf = %s", got)
	}
}
