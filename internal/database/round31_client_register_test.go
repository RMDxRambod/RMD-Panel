package database

import (
	"errors"
	"testing"
)

// Round 31: a bound IP whose owner reseller record is gone
// (orphan) still conflicts — the orphan serves as a master
// client, so a second account must not claim its address.
func TestRound31RegisterIPOrphanOwnerConflicts(t *testing.T) {
	db := clientsFixture(t)
	orphan := round6Client("orphan", "secret-orphan")
	orphan.OwnerResellerID = "deleted-reseller"
	orphan.AllowedIPs = []string{"45.33.10.7"}
	if err := db.SaveClient(orphan); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveClient(round6Client("claimer", "secret-claimer")); err != nil {
		t.Fatal(err)
	}
	_, _, err := db.RegisterIPForClientSecret("claimer", "secret-claimer", "45.33.10.7")
	if !errors.Is(err, ErrDuplicateIPConflict) {
		t.Fatalf("orphan IP claim err = %v, want ErrDuplicateIPConflict", err)
	}
	// The orphan itself can still re-register its own address.
	if _, _, err := db.RegisterIPForClientSecret("orphan", "secret-orphan", "45.33.10.7"); err != nil {
		t.Fatalf("orphan self-register: %v", err)
	}
}
