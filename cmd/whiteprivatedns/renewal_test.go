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
