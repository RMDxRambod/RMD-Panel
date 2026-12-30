package service

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 58: account-state changes must drop the cached
// personal-DoH-link bind immediately (via the invalidator
// hook), not let a revoked secret / suspended account ride
// out the bind-cache TTL.

func TestRound58StateChangesInvalidateDeviceLink(t *testing.T) {
	svc, db, cleanup := setupClientFixture(t)
	defer cleanup()
	if err := db.SaveClient(database.Client{
		ID: "r58", UUID: database.GenerateUUID(), Name: "r58",
		Token: "tok-r58", AllowedIPs: []string{"203.0.113.10"},
		Enabled: true, CreatedAt: time.Now(),
		RegisterSecret: "fixturesecret-r58",
	}); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	var invalidated []string
	svc.SetDeviceLinkInvalidator(func(token string) {
		invalidated = append(invalidated, token)
	})
	svc.Reload()
	// Full reload clears every cached bind (empty token).
	if len(invalidated) == 0 || invalidated[len(invalidated)-1] != "" {
		t.Fatalf("Reload invalidations = %q, want clear-all last", invalidated)
	}
	invalidated = nil

	// Secret regeneration revokes the old secret at once.
	if _, err := svc.RegenerateRegisterSecret("r58"); err != nil {
		t.Fatalf("RegenerateRegisterSecret: %v", err)
	}
	if len(invalidated) != 1 || invalidated[0] != "tok-r58" {
		t.Fatalf("regenerate invalidations = %q, want [tok-r58]", invalidated)
	}
	invalidated = nil

	// Suspension (toggle off) likewise.
	if _, err := svc.ToggleClient("r58", false); err != nil {
		t.Fatalf("ToggleClient: %v", err)
	}
	if len(invalidated) != 1 || invalidated[0] != "tok-r58" {
		t.Fatalf("toggle invalidations = %q, want [tok-r58]", invalidated)
	}
}
