package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"log"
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

// ensureACMEAccountKey makes the manager's account key durable
// before it can be registered: an existing key is (re)stored, a
// missing one is generated, installed on the manager and stored
// — in that order, so the stored bytes are exactly the key the
// next registration will present.
func ensureACMEAccountKey(m *acme.Manager, persist func([]byte) error) error {
	if key := m.AccountKey(); len(key) > 0 {
		return persist(key)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	pemBytes := pem.EncodeToMemory(
		&pem.Block{Type: "PRIVATE KEY", Bytes: der})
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
