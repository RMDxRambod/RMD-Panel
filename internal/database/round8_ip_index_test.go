package database

import (
	"path/filepath"
	"testing"
	"time"

	"whiteprivatedns/internal/crypto"
)

// Round 8: IP ownership resolves through the blind index without
// decrypting every client; point reads fetch only reported IDs.
func TestRound8ClientIPOwnersAndPointRead(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	db, err := Open(filepath.Join(t.TempDir(), "t.db"), cipher)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, c := range []Client{
		{ID: "c1", Name: "One", Token: "tok1", Enabled: true,
			AllowedIPs: []string{"203.0.113.10"}, ExpiresAt: time.Now().Add(time.Hour)},
		{ID: "c2", Name: "Two", Token: "tok2", Enabled: true,
			AllowedIPs: []string{"203.0.113.11", "2001:db8::5"}, ExpiresAt: time.Now().Add(time.Hour)},
	} {
		if err := db.SaveClient(c); err != nil {
			t.Fatal(err)
		}
	}
	owners, err := db.ClientIPOwners([]string{"203.0.113.11", "2001:0db8::5", "198.51.100.1", "garbage"})
	if err != nil {
		t.Fatal(err)
	}
	if owners["203.0.113.11"] != "c2" || owners["2001:0db8::5"] != "c2" {
		t.Fatalf("owners = %v", owners)
	}
	if _, ok := owners["198.51.100.1"]; ok {
		t.Fatalf("unbound IP claimed: %v", owners)
	}
	got, err := db.GetClientsRawByIDs([]string{"c2", "missing"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["c2"].ID != "c2" {
		t.Fatalf("point read = %v", got)
	}
}
