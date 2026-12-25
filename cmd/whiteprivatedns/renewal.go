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
// Returns the loop handle: beginStop() gates new passes/checks
// and join() waits for an in-flight pass (round 12). The old
// bare stop channel was closed by a defer and never joined, so
// a renewal pass in flight at shutdown -- the IP-certificate
// RenewIfDue runs synchronously in this goroutine and is not
// registered with the web server's trackACME wait group --
// kept writing certificate/status/account-key records after
// webServer.Stop() returned and raced db.Close().
type acmeRenewalLoop struct {
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
	mu       sync.Mutex
	stopping bool
}

// beginStop prevents any new pass or renewal check from
// starting. A check already in flight is not interrupted here:
// its context is the web server's, cancelled by Stop, and
// join() then waits for it to unwind.
func (l *acmeRenewalLoop) beginStop() {
	l.mu.Lock()
	l.stopping = true
	l.mu.Unlock()
	l.stopOnce.Do(func() { close(l.stop) })
}

func (l *acmeRenewalLoop) isStopping() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stopping
}

// join waits up to timeout for the loop goroutine (and any
// in-flight pass) to finish. False means it is still running:
// the caller logs it rather than hanging shutdown forever.
func (l *acmeRenewalLoop) join(timeout time.Duration) bool {
	select {
	case <-l.done:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (l *acmeRenewalLoop) stopAndJoin(timeout time.Duration) bool {
	l.beginStop()
	return l.join(timeout)
}

// acmeRenewalInterval is the pass cadence (var for tests).
var acmeRenewalInterval = 6 * time.Hour

func startACMERenewalLoop(m *acme.Manager, db *database.DB, renewChecks ...func()) *acmeRenewalLoop {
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
	loop := &acmeRenewalLoop{
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	go func() {
		defer close(loop.done)
		runPass := func() {
			defer func() {
				if rec := recover(); rec != nil {
					log.Printf("[ACME] renewal panic recovered: %v", rec)
				}
			}()
			runACMERenewalPassGated(m, persist, renewChecks,
				loop.isStopping)
		}
		// Immediate first pass (round 15): the old shape waited
		// a full six-hour tick, so a certificate that came due
		// while the panel was down (or a shortlived IP cert
		// near expiry at boot) sat unrenewed for hours after
		// every restart. The checks are due-gated themselves,
		// so an early pass is a no-op when nothing is due.
		runPass()
		ticker := time.NewTicker(acmeRenewalInterval)
		defer ticker.Stop()
		for {
			select {
			case <-loop.stop:
				return
			case <-ticker.C:
				runPass()
			}
		}
	}()
	return loop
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
	runACMERenewalPassGated(m, persist, renewChecks, nil)
}

// runACMERenewalPassGated additionally honours the shutdown
// gate (round 12): no new check starts once stopping, so a
// tick racing webServer.Stop() cannot begin an IP issuance
// after Stop. Persist-after still runs for a check that was
// already in flight -- join() keeps the DB open for it.
func runACMERenewalPassGated(m *acme.Manager, persist func([]byte) error,
	renewChecks []func(), stopping func() bool) {
	if stopping != nil && stopping() {
		return
	}
	if err := ensureACMEAccountKey(m, persist); err != nil {
		log.Printf("[ACME] renewal pass skipped: account key could not be persisted before registration: %v", err)
		return
	}
	for _, check := range renewChecks {
		if check == nil {
			continue
		}
		if stopping != nil && stopping() {
			return
		}
		check()
		if key := m.AccountKey(); len(key) > 0 {
			if err := persist(key); err != nil {
				log.Printf("[ACME] account key could not be persisted after renewal check: %v", err)
			}
		}
	}
}
