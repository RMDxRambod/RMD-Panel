package proxy

import (
	"testing"

	"whiteprivatedns/internal/database"
)

type round57Router struct{ allowed bool }

func (r round57Router) Route(string, string, bool, int) (*Route, bool) {
	return &Route{
		TenantID: "t1",
		ClientDomainAllowed: func(*database.Client, string) bool {
			return r.allowed
		},
	}, true
}

type round57Access struct{ client *database.Client }

func (a round57Access) IsIPAllowed(string) (*database.Client, bool) {
	return a.client, true
}
func (a round57Access) IsAllowAll() bool { return false }

// Round 57: an established relay must follow the CURRENT
// policy, not the matcher snapshot captured at admission.
func TestRound57StillAllowedUsesFreshPolicy(t *testing.T) {
	client := &database.Client{ID: "c1", Enabled: true}
	e := &relayEntry{
		tenantKey: "t1", clientIP: "203.0.113.5",
		hostname: "game.example.net", clientID: "c1",
		access:              round57Access{client},
		clientDomainAllowed: func(*database.Client, string) bool { return true },
	}
	s := &Server{router: round57Router{allowed: false}}
	if s.stillAllowed(e) {
		t.Fatal("relay kept old policy after plan removal")
	}
	s.router = round57Router{allowed: true}
	if !s.stillAllowed(e) {
		t.Fatal("relay severed while current policy allows it")
	}
}
