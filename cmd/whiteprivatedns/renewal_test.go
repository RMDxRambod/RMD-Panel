package main

import (
	"errors"
	"testing"

	"whiteprivatedns/internal/service/acme"
)

// Round 9 bug 13 (panel): the ACME account key must be durable
// before any renewal check can register the account, and a
// persist failure skips the pass instead of registering an
// account whose key would be lost on restart.
func TestRound9RenewalPersistsKeyBeforeChecks(t *testing.T) {
	m := &acme.Manager{}
	var persisted []byte
	persist := func(key []byte) error {
		persisted = append([]byte(nil), key...)
		return nil
	}
	checked := false
	runACMERenewalPass(m, persist, []func(){func() {
		checked = true
		if len(persisted) == 0 {
			t.Error("renewal check ran before account key was persisted")
		}
		if string(persisted) != string(m.AccountKey()) {
			t.Error("persisted key is not the manager's key")
		}
	}})
	if !checked {
		t.Fatal("renewal check did not run")
	}
	if len(m.AccountKey()) == 0 {
		t.Fatal("manager has no account key after pass")
	}
}

func TestRound9RenewalSkipsPassWhenPersistFails(t *testing.T) {
	m := &acme.Manager{}
	persist := func([]byte) error { return errors.New("db down") }
	checked := false
	runACMERenewalPass(m, persist, []func(){func() { checked = true }})
	if checked {
		t.Fatal("renewal check ran despite persist failure")
	}
}

func TestRound9EnsureKeyReusesExisting(t *testing.T) {
	m := &acme.Manager{AccountKeyPEM: []byte("existing-key")}
	var persisted []byte
	if err := ensureACMEAccountKey(m, func(key []byte) error {
		persisted = key
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if string(persisted) != "existing-key" {
		t.Fatalf("persisted %q, want existing key", persisted)
	}
}

// Round 10 bug 2: the account key is seeded (generated +
// persisted) BEFORE the manager exists, so boot issuance and
// the renewal loop can never register two different accounts.
func TestRound10SeedACMEAccountKey(t *testing.T) {
	var persisted []byte
	key, err := seedACMEAccountKey(nil, func(k []byte) error {
		persisted = append([]byte(nil), k...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(key) == 0 || string(key) != string(persisted) {
		t.Fatal("seeded key is not the persisted key")
	}
	// Existing key: returned as-is, persist untouched.
	called := false
	key2, err := seedACMEAccountKey([]byte("stored"), func([]byte) error {
		called = true
		return nil
	})
	if err != nil || string(key2) != "stored" || called {
		t.Fatalf("existing seed = %q, %v, persist called=%v", key2, err, called)
	}
	// Persist failure: the key is still returned (one account
	// this process) together with the error.
	key3, err := seedACMEAccountKey(nil, func([]byte) error {
		return errors.New("db down")
	})
	if err == nil || len(key3) == 0 {
		t.Fatalf("persist-failure seed = %d bytes, err %v", len(key3), err)
	}
}

// Concurrent ensures generate exactly one key.
func TestRound10EnsureACMEAccountKeyConcurrent(t *testing.T) {
	m := &acme.Manager{}
	keys := make(chan string, 16)
	done := make(chan struct{})
	for i := 0; i < 16; i++ {
		go func() {
			_ = ensureACMEAccountKey(m, func(k []byte) error {
				keys <- string(k)
				return nil
			})
			done <- struct{}{}
		}()
	}
	for i := 0; i < 16; i++ {
		<-done
	}
	close(keys)
	seen := map[string]bool{}
	for k := range keys {
		seen[k] = true
	}
	if len(seen) != 1 {
		t.Fatalf("concurrent ensure persisted %d distinct keys", len(seen))
	}
}
