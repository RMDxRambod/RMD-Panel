package service

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 8: a +30d renewal capped a lifetime (zero-expiry)
// subscription at 30 days. RenewClient and DaysToAdd must never
// stamp a finite expiry onto a zero one.
func TestRound8LifetimeRenewalStaysLifetime(t *testing.T) {
	svc, db, cleanup := setupClientFixture(t)
	defer cleanup()

	if err := db.SaveClient(database.Client{
		ID: "life1", UUID: database.GenerateUUID(), Name: "lifetime",
		Token: "tok-life", Enabled: false, CreatedAt: time.Now(),
		RegisterSecret: "fixturesecret-life",
		// ExpiresAt zero = lifetime.
	}); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	svc.Reload()

	if err := svc.RenewClient("life1", 30); err != nil {
		t.Fatalf("RenewClient: %v", err)
	}
	c, err := svc.GetClient("life1")
	if err != nil {
		t.Fatal(err)
	}
	if !c.ExpiresAt.IsZero() {
		t.Errorf("lifetime expiry became %v after +30d renew", c.ExpiresAt)
	}
	if !c.Enabled {
		t.Error("renewal did not re-enable the lifetime client")
	}

	days := 30
	if _, err := svc.UpdateClient("life1", UpdateClientRequest{DaysToAdd: &days}); err != nil {
		t.Fatalf("UpdateClient DaysToAdd: %v", err)
	}
	c, err = svc.GetClient("life1")
	if err != nil {
		t.Fatal(err)
	}
	if !c.ExpiresAt.IsZero() {
		t.Errorf("lifetime expiry became %v after DaysToAdd", c.ExpiresAt)
	}

	// Explicitly clearing the expiry to lifetime in the same
	// request as DaysToAdd also stays lifetime.
	dated, err := svc.CreateClient("dated", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	zero := time.Time{}
	if _, err := svc.UpdateClient(dated.ID, UpdateClientRequest{ExpiresAt: &zero, DaysToAdd: &days}); err != nil {
		t.Fatalf("UpdateClient clear+add: %v", err)
	}
	c, err = svc.GetClient(dated.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !c.ExpiresAt.IsZero() {
		t.Errorf("cleared expiry became %v after DaysToAdd in same request", c.ExpiresAt)
	}

	// Dated clients still extend from their expiry, expired ones
	// from now.
	dated, err = svc.CreateClient("dated2", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	before := dated.ExpiresAt
	if err := svc.RenewClient(dated.ID, 30); err != nil {
		t.Fatal(err)
	}
	c, err = svc.GetClient(dated.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := before.Add(30 * 24 * time.Hour); !c.ExpiresAt.Equal(want) {
		t.Errorf("dated renew expiry = %v, want %v", c.ExpiresAt, want)
	}
}
