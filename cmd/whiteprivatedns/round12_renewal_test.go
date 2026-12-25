package main

// Round 12: the ACME renewal loop was never joined at
// shutdown and a pass could start checks after Stop.

import (
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service/acme"
)

func TestRound12RenewalPassGatedByStop(t *testing.T) {
	m := &acme.Manager{AccountKeyPEM: []byte("key")}
	persist := func([]byte) error { return nil }
	ran := false
	runACMERenewalPassGated(m, persist,
		[]func(){func() { ran = true }},
		func() bool { return true })
	if ran {
		t.Fatal("renewal check started after stop gate closed")
	}
	// Gate closing mid-pass stops the remaining checks.
	stopping := false
	var order []int
	runACMERenewalPassGated(m, persist, []func(){
		func() { order = append(order, 1); stopping = true },
		func() { order = append(order, 2) },
	}, func() bool { return stopping })
	if len(order) != 1 {
		t.Fatalf("checks after gate closed ran: %v", order)
	}
}

func TestRound12RenewalLoopJoin(t *testing.T) {
	dir := t.TempDir()
	cipher, err := crypto.LoadOrGenerateMasterKey(filepath.Join(dir, "k.key"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(filepath.Join(dir, "t.db"), cipher)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	old := acmeRenewalInterval
	acmeRenewalInterval = 10 * time.Millisecond
	defer func() { acmeRenewalInterval = old }()

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var checks atomic.Int32
	loop := startACMERenewalLoop(&acme.Manager{}, db, func() {
		if checks.Add(1) == 1 {
			started <- struct{}{}
			<-release // in-flight pass, like IP issuance
		}
	})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal check never started")
	}
	loop.beginStop()
	if loop.join(50 * time.Millisecond) {
		t.Fatal("join returned while a pass was still in flight")
	}
	close(release)
	if !loop.join(5 * time.Second) {
		t.Fatal("loop did not finish after in-flight pass unwound")
	}
	// No further checks after stop.
	n := checks.Load()
	time.Sleep(50 * time.Millisecond)
	if checks.Load() != n {
		t.Fatal("renewal check ran after loop stopped")
	}
	// Idempotent.
	if !loop.stopAndJoin(time.Second) {
		t.Fatal("second stopAndJoin failed")
	}
}
