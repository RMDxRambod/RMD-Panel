package service

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 52: reseller bulk renewal must not pass the panel term
// cap and must not resurrect a manually disabled user.
func TestRound52BulkRenewCapped(t *testing.T) {
	svc, db, cleanup := setupClientFixture(t)
	defer cleanup()
	now := time.Now()
	capAt := now.Add(10 * 24 * time.Hour).Unix()
	for _, c := range []database.Client{
		{ID: "r52-a", UUID: database.GenerateUUID(), Name: "a",
			Token: "tok-r52-a", Enabled: true,
			ExpiresAt: now.Add(24 * time.Hour), CreatedAt: now},
		{ID: "r52-b", UUID: database.GenerateUUID(), Name: "b",
			Token: "tok-r52-b", Enabled: false,
			ExpiresAt: now.Add(24 * time.Hour), CreatedAt: now},
	} {
		if err := db.SaveClient(c); err != nil {
			t.Fatal(err)
		}
	}
	renewed, failed := svc.RenewClientsBulkOnceCapped(
		[]string{"r52-a", "r52-b"}, 3650, "r52-bulk", capAt)
	if len(failed) != 0 || len(renewed) != 2 {
		t.Fatalf("renewed=%d failed=%v", len(renewed), failed)
	}
	for _, id := range []string{"r52-a", "r52-b"} {
		c, err := db.GetClient(id)
		if err != nil {
			t.Fatal(err)
		}
		if c.ExpiresAt.Unix() > capAt {
			t.Fatalf("%s expiry %v passes cap %v", id, c.ExpiresAt, capAt)
		}
	}
	b, err := db.GetClient("r52-b")
	if err != nil {
		t.Fatal(err)
	}
	if b.Enabled {
		t.Fatal("manually disabled user was resurrected by bulk renewal")
	}
}
