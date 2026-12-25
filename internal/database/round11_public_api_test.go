package database

import (
	"path/filepath"
	"sync"
	"testing"

	"whiteprivatedns/internal/crypto"
)

func round11TestDB(t *testing.T) *DB {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	db, err := Open(filepath.Join(t.TempDir(), "round11.db"), cipher)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// Round 11 item 7: a revoked key stops resolving immediately
// (generation-guarded cache), concurrent lookups during the
// revoke cannot resurrect it, and last-used stamps for deleted
// keys are pruned.
func TestRound11PublicAPIKeyCacheRevoke(t *testing.T) {
	db := round11TestDB(t)
	if err := db.MutatePublicAPIState(func(st *PublicAPIState) error {
		st.Keys = append(st.Keys, PublicAPIKey{
			ID: "k1", Name: "k", Hash: "hash1", Scopes: []string{"read"},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if db.FindPublicAPIKeyByHash("hash1") == nil {
		t.Fatal("key not found before revoke")
	}
	// Concurrent lookups racing the revoke.
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = db.FindPublicAPIKeyByHash("hash1")
			}
		}()
	}
	if err := db.MutatePublicAPIState(func(st *PublicAPIState) error {
		st.Keys[0].RevokedAt = 12345
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	for i := 0; i < 10; i++ {
		if db.FindPublicAPIKeyByHash("hash1") != nil {
			t.Fatal("revoked key still resolves from cache")
		}
	}
	// Last-used prune: stamp a deleted key id, flush, then a
	// mutation prunes it from memory and the stored record.
	db.publicAPILastFlush = 0
	db.NotePublicAPIKeyUsed("deleted-key")
	stored := map[string]int64{}
	if err := db.GetSetting(publicAPILastUsedKey, &stored); err != nil {
		t.Fatal(err)
	}
	if stored["deleted-key"] == 0 {
		t.Fatal("last-used stamp not flushed")
	}
	if err := db.MutatePublicAPIState(func(st *PublicAPIState) error { return nil }); err != nil {
		t.Fatal(err)
	}
	stored = map[string]int64{}
	if err := db.GetSetting(publicAPILastUsedKey, &stored); err != nil {
		t.Fatal(err)
	}
	if _, ok := stored["deleted-key"]; ok {
		t.Fatal("deleted key last-used stamp not pruned from record")
	}
	db.publicAPICacheMu.Lock()
	_, inMem := db.publicAPILastUsed["deleted-key"]
	db.publicAPICacheMu.Unlock()
	if inMem {
		t.Fatal("deleted key last-used stamp not pruned from memory")
	}
}
