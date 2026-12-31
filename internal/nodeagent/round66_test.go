package nodeagent

import (
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 66: noteRegisteredIP prunes the client's stale IPs;
// a cap=1 user who moved must not leave the old IP behind.
func TestRound66NoteRegisteredIPPrunesStale(t *testing.T) {
	tn := &tenantRuntime{}
	tn.state.Store(&tenantState{clientsByIP: map[string]*database.Client{
		"203.0.113.7": {ID: "u1", Enabled: true, AllowedIPs: []string{"203.0.113.7"}},
		"203.0.113.8": {ID: "u2", Enabled: true, AllowedIPs: []string{"203.0.113.8"}},
	}})
	tn.noteRegisteredIP(&database.Client{
		ID: "u1", Enabled: true, AllowedIPs: []string{"203.0.113.9"}})
	if c := tn.registeredClient("203.0.113.7"); c != nil {
		t.Fatalf("stale IP still registered to %+v", c)
	}
	if c := tn.registeredClient("203.0.113.9"); c == nil || c.ID != "u1" {
		t.Fatalf("new IP = %+v, want u1", c)
	}
	if c := tn.registeredClient("203.0.113.8"); c == nil || c.ID != "u2" {
		t.Fatalf("other client disturbed: %+v", c)
	}
}
