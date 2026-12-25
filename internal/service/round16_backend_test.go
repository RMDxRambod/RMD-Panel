package service

// Round 16 backend regressions (service surface): item 6
// (internal index offer expiry) and item 10 (backup import
// manual/trial caps and invariants).

import (
	"fmt"
	"testing"
	"time"

	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
)

// Item 6: crossing PanelOfferExpiresAt in a sweep drops the
// panel's users from the internal index with no client write.
func TestRound16SweepDropsOfferExpiredClients(t *testing.T) {
	db := testDB(t)
	now := time.Now()
	if err := db.SaveReseller(database.Reseller{
		ID: "r16", Username: "r16owner", Enabled: true,
		PanelOfferExpiresAt: now.Unix() + 2,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveResellerWallet(database.ResellerWallet{
		ResellerID: "r16", BillingMode: database.BillingPayg,
		BalanceMicro: 1_000_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveClient(database.Client{
		ID: "c16", Name: "u", Token: "tok-r16", Enabled: true,
		ProfilePlan: "gaming", OwnerResellerID: "r16",
		AllowedIPs: []string{"198.51.100.16"},
		ExpiresAt:  now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	svc := NewClientService(db, false)
	if _, ok := svc.IsIPAllowed("198.51.100.16"); !ok {
		t.Fatal("client not in resolver index before expiry")
	}
	svc.sweepClients(now) // records the sweep instant
	// reloadCache reads the wall clock, so cross the boundary
	// for real (2s offer) before the second sweep.
	time.Sleep(2300 * time.Millisecond)
	svc.sweepClients(time.Now())
	if _, ok := svc.IsIPAllowed("198.51.100.16"); ok {
		t.Fatal("offer-expired panel user still in resolver index after sweep")
	}
}

// Item 10: restore enforces the manual/trial user cap from the
// wallet mode (not only UserCapEnforced) and refuses broken
// manual/trial invariants and duplicate Telegram ids.
func TestRound16BackupManualTrialInvariants(t *testing.T) {
	hash, err := crypto.HashPassword("Zx7-quiet-lantern-web")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	build := func(mutate func(r *database.Reseller, w *database.ResellerWallet), users int) []byte {
		src := testDB(t)
		r := database.Reseller{
			ID: "r1", Username: "reseller1", PasswordHash: hash, Enabled: true,
			NodeMode: database.NodeModeOwn, MaxUsers: 1,
			PanelOfferExpiresAt: now + 30*86400,
		}
		w := database.ResellerWallet{ResellerID: "r1", BillingMode: database.BillingManual}
		if mutate != nil {
			mutate(&r, &w)
		}
		if err := src.SaveReseller(r); err != nil {
			t.Fatal(err)
		}
		if err := src.SaveResellerWallet(w); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < users; i++ {
			if err := src.SaveClient(database.Client{
				ID: fmt.Sprint("c", i), Name: fmt.Sprint("u", i),
				Token: fmt.Sprint("tok-", i), Enabled: true,
				ProfilePlan: "gaming", OwnerResellerID: "r1",
			}); err != nil {
				t.Fatal(err)
			}
		}
		archive, err := BuildBackupArchive(src, "correct horse battery")
		if err != nil {
			t.Fatal(err)
		}
		return archive
	}
	// Manual cap from mode alone (UserCapEnforced=false in archive).
	if _, err := RestoreBackupArchive(testDB(t), build(nil, 2), "correct horse battery"); err == nil {
		t.Fatal("manual over-cap restore accepted")
	}
	// Trial over cap likewise.
	if _, err := RestoreBackupArchive(testDB(t), build(func(r *database.Reseller, w *database.ResellerWallet) {
		w.BillingMode = database.BillingTrial
		w.TrialEndsAt = now + 86400
	}, 2), "correct horse battery"); err == nil {
		t.Fatal("trial over-cap restore accepted")
	}
	// Manual without a fixed term.
	if _, err := RestoreBackupArchive(testDB(t), build(func(r *database.Reseller, w *database.ResellerWallet) {
		r.PanelOfferExpiresAt = 0
	}, 1), "correct horse battery"); err == nil {
		t.Fatal("manual panel without term restored")
	}
	// Trial without an end.
	if _, err := RestoreBackupArchive(testDB(t), build(func(r *database.Reseller, w *database.ResellerWallet) {
		w.BillingMode = database.BillingTrial
		w.TrialEndsAt = 0
	}, 1), "correct horse battery"); err == nil {
		t.Fatal("trial panel without end restored")
	}
	// Negative manual accumulator.
	if _, err := RestoreBackupArchive(testDB(t), build(func(r *database.Reseller, w *database.ResellerWallet) {
		w.ManualTrafficUsedBytes = -1
	}, 1), "correct horse battery"); err == nil {
		t.Fatal("negative manual accumulator restored")
	}
	// A valid manual archive still restores, normalized enforced.
	dst := testDB(t)
	if _, err := RestoreBackupArchive(dst, build(nil, 1), "correct horse battery"); err != nil {
		t.Fatalf("valid manual restore: %v", err)
	}
	r, err := dst.GetReseller("r1")
	if err != nil || r == nil || !r.UserCapEnforced || r.ExpiresAt != 0 {
		t.Fatalf("restored manual panel not normalized: %+v %v", r, err)
	}
}
