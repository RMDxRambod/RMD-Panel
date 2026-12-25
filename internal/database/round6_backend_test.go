package database

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func round6Client(id, secret string) Client {
	return Client{
		ID: id, Name: id, Token: "tok-" + id, RegisterSecret: secret,
		Enabled: true, MaxClients: 1, ProfilePlan: "gaming",
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}
}

// Round 6 bug 2: two accounts racing for one IP — exactly one wins.
func TestRound6RegisterIPConcurrentConflict(t *testing.T) {
	db := clientsFixture(t)
	for _, id := range []string{"a", "b"} {
		if err := db.SaveClient(round6Client(id, "secret-"+id)); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	results := make([]error, 2)
	for i, id := range []string{"a", "b"} {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			_, _, err := db.RegisterIPForClientSecret(id, "secret-"+id, "203.0.113.7")
			results[i] = err
		}(i, id)
	}
	wg.Wait()
	ok, conflict := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrDuplicateIPConflict):
			conflict++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("ok=%d conflict=%d, want 1/1", ok, conflict)
	}
}

// Round 6 bug 2: registration must not rewind flushed traffic,
// resurrect a disabled account, or accept a rotated secret.
func TestRound6RegisterIPFreshRecord(t *testing.T) {
	db := clientsFixture(t)
	if err := db.SaveClient(round6Client("a", "old-secret")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddClientTraffic(map[string]uint64{"a": 5000}); err != nil {
		t.Fatal(err)
	}
	c, _, err := db.RegisterIPForClientSecret("a", "old-secret", "203.0.113.8")
	if err != nil {
		t.Fatal(err)
	}
	if c.TrafficUsedBytes != 5000 {
		t.Fatalf("traffic rewound to %d", c.TrafficUsedBytes)
	}
	// Rotate the secret; the old one dies immediately.
	if _, err := db.MutateClient("a", func(c *Client) error {
		c.RegisterSecret = "new-secret"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RegisterIPForClientSecret("a", "old-secret", "203.0.113.9"); !errors.Is(err, ErrClientNotFound) {
		t.Fatalf("old secret: err=%v", err)
	}
	// Disable; registration must refuse, not resurrect.
	if _, err := db.MutateClient("a", func(c *Client) error {
		c.Enabled = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RegisterIPForClientSecret("a", "new-secret", "203.0.113.9"); err == nil {
		t.Fatal("disabled account registered an IP")
	}
	stored, err := db.GetClient("a")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Enabled || stored.TrafficUsedBytes != 5000 {
		t.Fatalf("stored record mutated: enabled=%v traffic=%d", stored.Enabled, stored.TrafficUsedBytes)
	}
}

// Round 6 bug 11: last-used stamps live outside the blob and the
// key index resolves without a blob rewrite.
func TestRound6PublicAPIKeyIndexAndLastUsed(t *testing.T) {
	db := clientsFixture(t)
	err := db.MutatePublicAPIState(func(st *PublicAPIState) error {
		st.Keys = append(st.Keys, PublicAPIKey{ID: "k1", Hash: "hash1", Scopes: []string{"read"}})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if k := db.FindPublicAPIKeyByHash("hash1"); k == nil || k.ID != "k1" {
		t.Fatalf("lookup: %+v", k)
	}
	db.NotePublicAPIKeyUsed("k1")
	st := db.LoadPublicAPIState()
	if len(st.Keys) != 1 || st.Keys[0].LastUsedAt == 0 {
		t.Fatalf("last-used not overlaid: %+v", st.Keys)
	}
	// Revoke via mutate invalidates the index immediately.
	err = db.MutatePublicAPIState(func(st *PublicAPIState) error {
		st.Keys[0].RevokedAt = 1
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if k := db.FindPublicAPIKeyByHash("hash1"); k != nil {
		t.Fatalf("revoked key still resolves: %+v", k)
	}
}
