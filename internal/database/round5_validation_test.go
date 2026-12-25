package database

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	bolt "go.etcd.io/bbolt"
	"whiteprivatedns/internal/crypto"
)

func round5DB(t *testing.T) (*DB, string, *crypto.Cipher) {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "t.db")
	db, err := Open(path, cipher)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, path, cipher
}

func TestRound5UniquenessAtomic(t *testing.T) {
	db, _, _ := round5DB(t)
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = db.SaveReseller(Reseller{
				ID: "r" + string(rune('a'+i)), Username: "same-name",
				PasswordHash: "pbkdf2-sha256$1000$c2FsdA$aGFzaA",
			})
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("concurrent same username: %d succeeded, want 1", ok)
	}
	if err := db.SaveClient(Client{ID: "c1", Name: "A", Token: "tok", UUID: "u1"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveClient(Client{ID: "c2", Name: "B", Token: "tok", UUID: "u2"}); err == nil {
		t.Fatal("duplicate token accepted")
	}
	if err := db.SaveClient(Client{ID: "c3", Name: "C", Token: "tok3", UUID: "u1"}); err == nil {
		t.Fatal("duplicate UUID accepted")
	}
}

func TestRound5CorruptSettingNotOverwritten(t *testing.T) {
	db, _, _ := round5DB(t)
	if err := db.SetSetting("public_api", map[string]any{"keys": []any{}}); err != nil {
		t.Fatal(err)
	}
	// Corrupt the stored record directly.
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSettings)
		if b == nil {
			return nil
		}
		return b.Put([]byte("public_api"), []byte("not-sealed-garbage"))
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("public_api", map[string]any{"keys": []any{}}); err == nil {
		t.Fatal("corrupt setting overwritten with empty state")
	}
	if _, err := db.LoadPublicAPIStateErr(); err == nil {
		t.Fatal("corrupt public_api read as empty")
	}
	if err := db.MutatePublicAPIState(func(st *PublicAPIState) error { return nil }); err == nil {
		t.Fatal("mutate over corrupt public_api succeeded")
	}
}

func TestRound5SchemaDowngradeGuard(t *testing.T) {
	db, path, cipher := round5DB(t)
	if err := db.SetSetting("schema_version", CurrentSchemaVersion+1); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := Open(path, cipher); err == nil ||
		!strings.Contains(err.Error(), "schema") {
		t.Fatalf("newer schema opened by older binary: %v", err)
	}
}

func TestRound5UnknownFieldPreserved(t *testing.T) {
	db, _, _ := round5DB(t)
	if err := db.SaveClient(Client{ID: "c1", Name: "A", Token: "tok"}); err != nil {
		t.Fatal(err)
	}
	readRaw := func() []byte {
		var raw []byte
		_ = db.bolt.View(func(tx *bolt.Tx) error {
			if b := tx.Bucket(bucketClients); b != nil {
				raw = append([]byte(nil), b.Get([]byte("c1"))...)
			}
			return nil
		})
		return raw
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(readRaw(), &m); err != nil {
		t.Fatal(err)
	}
	m["future_field"] = json.RawMessage(`{"x":1}`)
	sealed, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketClients).Put([]byte("c1"), sealed)
	}); err != nil {
		t.Fatal(err)
	}
	c, err := db.GetClient("c1")
	if err != nil {
		t.Fatal(err)
	}
	c.Name = "B"
	if err := db.SaveClient(*c); err != nil {
		t.Fatal(err)
	}
	var m2 map[string]json.RawMessage
	if err := json.Unmarshal(readRaw(), &m2); err != nil {
		t.Fatal(err)
	}
	if _, ok := m2["future_field"]; !ok {
		t.Fatalf("unknown field dropped on save: %v", m2)
	}
}
