package nodeagent

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 63: a recycled CGNAT address held by an expired or
// disabled account must not poison the live holder.
func TestRound63DeadHolderDoesNotPoisonLiveIP(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	for _, all := range [][]database.Client{
		{
			{ID: "dead", Enabled: true, ExpiresAt: past, AllowedIPs: []string{"203.0.113.7"}},
			{ID: "live", Enabled: true, AllowedIPs: []string{"203.0.113.7"}},
		},
		{
			{ID: "live", Enabled: true, AllowedIPs: []string{"203.0.113.7"}},
			{ID: "dead", Enabled: false, AllowedIPs: []string{"203.0.113.7"}},
		},
	} {
		byIP := buildClientsByIP(all)
		if c := byIP["203.0.113.7"]; c == nil || c.ID != "live" {
			t.Fatalf("byIP = %+v, want live", c)
		}
	}
	// Two live holders stay ambiguous (fail closed).
	byIP := buildClientsByIP([]database.Client{
		{ID: "a", Enabled: true, AllowedIPs: []string{"203.0.113.8"}},
		{ID: "b", Enabled: true, AllowedIPs: []string{"203.0.113.8"}},
	})
	if _, ok := byIP["203.0.113.8"]; ok {
		t.Fatal("live-vs-live must stay ambiguous")
	}
	// noteRegisteredIP: live newcomer replaces dead holder.
	tn := &tenantRuntime{}
	tn.state.Store(&tenantState{clientsByIP: map[string]*database.Client{
		"203.0.113.9": {ID: "dead", Enabled: false, AllowedIPs: []string{"203.0.113.9"}},
	}})
	tn.noteRegisteredIP(&database.Client{ID: "live", Enabled: true, AllowedIPs: []string{"203.0.113.9"}})
	if c := tn.registeredClient("203.0.113.9"); c == nil || c.ID != "live" {
		t.Fatalf("registeredClient = %+v, want live", c)
	}
}
