package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log"
	"sync"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service/acme"
)

// startACMERenewalLoop runs one renewal pass every six hours
// (the shortlived IP certificate lives ~160 hours and renews at
// half-life, so a daily pass would leave too little retry margin). Each pass persists the
// ACME account key and then runs every surface's renewal check: the panel
// domain, the subscription portal's own certificate, and the DoH/DoT
// transports' certificate. The checks themselves live on the web server,
// which owns the records and the single-flighted issuance path — the loop is
// only the clock.
//
// The account key is persisted BEFORE any registration can use
// it (round 9): a fresh key is generated, handed to the manager
// and stored synchronously when the loop starts and again
// before every pass, and re-persisted after every check. The
// old flow stored it only at the top of a six-hour tick, after
// the boot/dashboard issuance had already registered the
// account — a crash in between orphaned that account and every
// retry registered a new one until the CA rate-limited us.
// If the key cannot be stored, the pass is skipped rather than
// registering an account whose key would not survive a restart.
//
// Returns a stop channel (closed by the caller's defer) rather than a
// function, matching StartExpirationWatcher's convention.
func startACMERenewalLoop(m *acme.Manager, db *database.DB, renewChecks ...func()) (stop chan struct{}) {
	persist := func(key []byte) error {
		state := struct {
			AccountKeyPEM []byte `json:"account_key"`
		}{AccountKeyPEM: key}
		return db.SetSetting("acme", state)
	}
	// Synchronous, before the goroutine and before any renewal
	// check this loop drives: the key that will register the
	// account is already durable.
	if err := ensureACMEAccountKey(m, persist); err != nil {
		log.Printf("[ACME] account key could not be persisted before registration: %v", err)
	}
	stop = make(chan struct{})
	go func() {
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				func() {
					defer func() {
						if rec := recover(); rec != nil {
							log.Printf("[ACME] renewal panic recovered: %v", rec)
						}
					}()
					runACMERenewalPass(m, persist, renewChecks)
				}()
			}
		}
	}()
	return stop
}

// acmeKeyMu serialises account-key seeding/ensuring in this
// package (round 10). The manager's own mutex is not reachable
// from here, and writing AccountKeyPEM bare raced a concurrent
// issuance reading it under that mutex.
var acmeKeyMu sync.Mutex

func generateACMEAccountKey() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(
		&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// seedACMEAccountKey returns the account key the manager must
// be CONSTRUCTED with: the persisted one, or a fresh one
// generated and persisted before any issuance can exist
// (round 10). Boot issuance used to start first and the
// renewal loop's synchronous ensure ran only later: with no
// stored key the boot issuance generated key A and registered
// it while ensure generated key B, overwrote the manager field
// and persisted B -- account A orphaned, and every retry
// re-registered until the CA rate-limited. Seeding before
// NewManager makes that interleaving impossible.
func seedACMEAccountKey(existing []byte,
	persist func([]byte) error) ([]byte, error) {
	acmeKeyMu.Lock()
	defer acmeKeyMu.Unlock()
	if len(existing) > 0 {
		return existing, nil
	}
	key, err := generateACMEAccountKey()
	if err != nil {
		return nil, err
	}
	if err := persist(key); err != nil {
		// Return the key anyway so this process registers ONE
		// account; the caller logs that it is not durable yet
		// and the renewal loop re-persists it before any pass.
		return key, err
	}
	return key, nil
}

// ensureACMEAccountKey makes the manager's account key durable
// before it can be registered: an existing key is (re)stored, a
// missing one is generated, installed on the manager and stored
// — in that order, so the stored bytes are exactly the key the
// next registration will present. It never generates a second
// key while an issuance is in flight (round 10): that issuance
// already owns whatever key it is registering, and overwriting
// the field would orphan its account.
func ensureACMEAccountKey(m *acme.Manager, persist func([]byte) error) error {
	acmeKeyMu.Lock()
	defer acmeKeyMu.Unlock()
	if key := m.AccountKey(); len(key) > 0 {
		return persist(key)
	}
	if m.Running() {
		return errors.New(
			"ACME issuance already running without a persisted account key; refusing to generate a second key")
	}
	pemBytes, err := generateACMEAccountKey()
	if err != nil {
		return err
	}
	m.AccountKeyPEM = pemBytes
	return persist(pemBytes)
}

// runACMERenewalPass is one renewal tick: persist-before,
// checks, persist-after each check (a check may have registered
// with a key the manager generated itself). A persist failure
// before the checks skips the pass — registering an account
// whose key cannot be stored is worse than a late renewal.
func runACMERenewalPass(m *acme.Manager, persist func([]byte) error, renewChecks []func()) {
	if err := ensureACMEAccountKey(m, persist); err != nil {
		log.Printf("[ACME] renewal pass skipped: account key could not be persisted before registration: %v", err)
		return
	}
	for _, check := range renewChecks {
		if check == nil {
			continue
		}
		check()
		if key := m.AccountKey(); len(key) > 0 {
			if err := persist(key); err != nil {
				log.Printf("[ACME] account key could not be persisted after renewal check: %v", err)
			}
		}
	}
}
