package service

import (
	"fmt"
	"strings"
	"testing"

	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
)

// Restore never lands a reseller over its enforced user cap: the
// archive is refused whole, before any write, with the cap named.
func TestBackupRestoreEnforcedUserCap(t *testing.T) {
	hash, err := crypto.HashPassword("Zx7-quiet-lantern-web")
	if err != nil {
		t.Fatal(err)
	}
	build := func(users int) []byte {
		src := testDB(t)
		r := database.Reseller{
			ID: "r1", Username: "reseller1", PasswordHash: hash, Enabled: true,
			NodeMode: database.NodeModeOwn, MaxUsers: 1, UserCapEnforced: true,
		}
		if err := src.SaveReseller(r); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < users; i++ {
			c := database.Client{
				ID: fmt.Sprint("c", i), Name: fmt.Sprint("u", i),
				Token: fmt.Sprint("tok-", i), Enabled: true,
				ProfilePlan: "gaming", OwnerResellerID: "r1",
			}
			if err := src.SaveClient(c); err != nil {
				t.Fatal(err)
			}
		}
		archive, err := BuildBackupArchive(src, "correct horse battery")
		if err != nil {
			t.Fatal(err)
		}
		return archive
	}

	dst := testDB(t)
	if _, err := RestoreBackupArchive(dst, build(2), "correct horse battery"); err == nil ||
		!strings.Contains(err.Error(), "سقف 1") {
		t.Fatalf("over-cap restore: %v", err)
	}
	if clients, _ := dst.ListClients(); len(clients) != 0 {
		t.Fatal("refused restore modified the destination")
	}
	if _, err := RestoreBackupArchive(dst, build(1), "correct horse battery"); err != nil {
		t.Fatalf("within-cap restore: %v", err)
	}
	clients, _ := dst.ListClients()
	if len(clients) != 1 {
		t.Fatalf("restored clients=%d, want 1", len(clients))
	}
}
