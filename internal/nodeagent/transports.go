package nodeagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/service/acme"
)

// Panel-managed DoH/DoT + node-side ACME (1.0.38).
//
// The listeners and the certificate live on the node, so the panel
// (server or shared-host) can only send desired state and read the
// reported state back over heartbeat — which is exactly what this
// file implements. ACME issuance also runs here: the HTTP-01
// challenge must be answered from port 80 of the domain that points
// at this node, something a shared host physically cannot do for it.

func (a *Agent) acmeCertPaths() (string, string) {
	return filepath.Join(a.cfg.DataDir, "acme.crt"), filepath.Join(a.cfg.DataDir, "acme.key")
}

// loadACMETransportCert returns the stored ACME pair if present.
func (a *Agent) loadACMETransportCert() (*tls.Config, int64) {
	crt, key := a.acmeCertPaths()
	cert, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		// Torn legacy migration fallback: the generation the
		// current symlink names is a whole pair by construction.
		genCrt := filepath.Join(a.cfg.DataDir, "acme.current", "cert.pem")
		genKey := filepath.Join(a.cfg.DataDir, "acme.current", "key.pem")
		cert, err = tls.LoadX509KeyPair(genCrt, genKey)
		if err != nil {
			return nil, 0
		}
	}
	var notAfter int64
	if len(cert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			notAfter = leaf.NotAfter.Unix()
		}
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, notAfter
}

// applyTransportsLocked applies the panel's DoH/DoT desired state.
// The TLS listeners are shared by every panel on this gateway, so a
// multi-panel gateway refuses per-panel transport control instead
// of letting one panel silently switch another panel's transports.
func (a *Agent) applyTransportsLocked(t *RemoteTransports) {
	if t == nil {
		return
	}
	if a.multiPanel() {
		a.transportsErr = "این نود به چند پنل وصل است؛ DoH/DoT مشترک است و از یک پنل مدیریت نمی‌شود"
		return
	}
	if a.dnsServer != nil {
		var errs []string
		if t.DoHEnabled != nil {
			if err := a.dnsServer.SetDoHEnabled(*t.DoHEnabled); err != nil {
				errs = append(errs, fmt.Sprintf("DoH: %v", err))
			}
		}
		if t.DoTEnabled != nil {
			if err := a.dnsServer.SetDoTEnabled(*t.DoTEnabled); err != nil {
				errs = append(errs, fmt.Sprintf("DoT: %v", err))
			}
		}
		a.transportsErr = strings.Join(errs, "; ")
	}
	// ACME: a new seq is an explicit issuance request; a known
	// domain with a certificate expiring inside 30 days renews
	// automatically. Single-flight with backoff: renewDue stays
	// true on every heartbeat until a renewal succeeds, so the
	// old code queued one issuance goroutine per heartbeat
	// behind acmeMu — an unbounded queue hammering the CA (and
	// burning its rate limit) whenever issuance kept failing.
	domain := strings.ToLower(strings.TrimSpace(t.ACMEDomain))
	if domain == "" {
		return
	}
	renewDue := a.certNotAfter > 0 && a.certNotAfter-time.Now().Unix() < 30*24*3600
	explicit := t.ACMESeq > a.acmeSeqApplied
	if !explicit && !renewDue {
		return
	}
	gate := acmeGateFor(a)
	gate.mu.Lock()
	if gate.running {
		// One issuance at a time; the latest explicit request
		// is remembered, renewals need no queue (still due).
		if explicit {
			gate.pendingDomain = domain
			gate.pendingEmail = strings.TrimSpace(t.ACMEEmail)
			gate.pendingSeq = t.ACMESeq
		}
		gate.mu.Unlock()
		return
	}
	if !explicit && time.Now().Before(gate.nextRetry) {
		gate.mu.Unlock()
		return // backing off after a failed renewal
	}
	gate.running = true
	gate.mu.Unlock()
	if explicit {
		a.acmeSeqApplied = t.ACMESeq
	}
	go a.issueACME(domain, strings.TrimSpace(t.ACMEEmail))
}

// acmeGate is the per-agent ACME single-flight/backoff state.
// It lives outside Agent (whose layout is shared with the
// heartbeat code) keyed by agent pointer.
type acmeGate struct {
	mu            sync.Mutex
	running       bool
	failures      int
	nextRetry     time.Time
	pendingDomain string
	pendingEmail  string
	pendingSeq    int64
}

var acmeGates sync.Map // *Agent -> *acmeGate

func acmeGateFor(a *Agent) *acmeGate {
	gate, _ := acmeGates.LoadOrStore(a, &acmeGate{})
	return gate.(*acmeGate)
}

// acmeBackoff is the renewal retry delay after n consecutive
// failures: 5m doubling to a 6h cap. Explicit panel requests
// (new seq) always run immediately.
func acmeBackoff(failures int) time.Duration {
	delay := 5 * time.Minute
	for i := 1; i < failures && delay < 6*time.Hour; i++ {
		delay *= 2
	}
	if delay > 6*time.Hour {
		delay = 6 * time.Hour
	}
	return delay
}

// finishACME records the issuance outcome in the gate and
// launches a remembered explicit request, if any.
func (a *Agent) finishACME(success bool) {
	gate := acmeGateFor(a)
	gate.mu.Lock()
	gate.running = false
	if success {
		gate.failures = 0
		gate.nextRetry = time.Time{}
	} else {
		gate.failures++
		gate.nextRetry = time.Now().Add(acmeBackoff(gate.failures))
	}
	domain, email, seq := gate.pendingDomain, gate.pendingEmail, gate.pendingSeq
	gate.pendingDomain, gate.pendingEmail, gate.pendingSeq = "", "", 0
	if domain != "" {
		gate.running = true
	}
	gate.mu.Unlock()
	if domain != "" {
		a.mu.Lock()
		if seq > a.acmeSeqApplied {
			a.acmeSeqApplied = seq
		}
		a.mu.Unlock()
		go a.issueACME(domain, email)
	}
}

func (a *Agent) issueACME(domain, email string) {
	a.acmeMu.Lock()
	defer a.acmeMu.Unlock()
	success := false
	defer func() { a.finishACME(success) }()
	a.mu.Lock()
	a.acmeStatus = "issuing:" + domain
	a.mu.Unlock()
	issue := a.acmeIssue
	if issue == nil {
		issue = a.issueACMEReal
	}
	certPEM, keyPEM, err := issue(domain, email)
	if err != nil {
		a.mu.Lock()
		a.acmeStatus = "error:" + err.Error()
		a.mu.Unlock()
		log.Printf("[Node] ACME issuance for %s failed: %v", domain, err)
		return
	}
	// Atomic pair: generation directory + one symlink switch,
	// so a crash never leaves a new cert beside the old key
	// (the old two WriteFiles could tear exactly there).
	if err := a.writeACMEpair(certPEM, keyPEM); err != nil {
		a.setACMEError(err)
		return
	}
	cfg, notAfter := a.loadACMETransportCert()
	if cfg == nil {
		a.setACMEError(fmt.Errorf("issued pair did not load"))
		return
	}
	a.mu.Lock()
	a.certNotAfter = notAfter
	a.acmeStatus = "issued:" + domain
	dnsServer := a.dnsServer
	a.mu.Unlock()
	if dnsServer != nil {
		if err := dnsServer.SetTLSConfig(cfg, &dohHandler{gateway: a.gateway}); err != nil {
			log.Printf("[Node] ACME pair installed but TLS rebind failed: %v", err)
		}
	}
	success = true
	log.Printf("[Node] ACME certificate issued for %s (DoH/DoT)", domain)
}

// writeACMEpair stores the pair in a versioned generation
// directory (acme.gen-<id>/cert.pem+key.pem, fsynced) and
// switches both canonical paths at once via the acme.current
// symlink. The previous generation is kept, older pruned.
func (a *Agent) writeACMEpair(certPEM, keyPEM []byte) error {
	dir := a.cfg.DataDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	crt, key := a.acmeCertPaths()
	currentPath := filepath.Join(dir, "acme.current")
	writeGen := func(cert, key []byte) (string, error) {
		var rnd [6]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", err
		}
		genName := "acme.gen-" + hex.EncodeToString(rnd[:])
		genDir := filepath.Join(dir, genName)
		if err := os.Mkdir(genDir, 0o700); err != nil {
			return "", err
		}
		if err := writeFileAtomic(filepath.Join(genDir, "cert.pem"), cert, 0o644); err != nil {
			_ = os.RemoveAll(genDir)
			return "", err
		}
		if err := writeFileAtomic(filepath.Join(genDir, "key.pem"), key, 0o600); err != nil {
			_ = os.RemoveAll(genDir)
			return "", err
		}
		if err := syncDir(genDir); err != nil {
			_ = os.RemoveAll(genDir)
			return "", err
		}
		return genName, syncDir(dir)
	}
	swapLink := func(path, target string) error {
		tmp, err := os.CreateTemp(dir, ".acme-link-*")
		if err != nil {
			return err
		}
		tmpName := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		defer func() { _ = os.Remove(tmpName) }()
		if err := os.Symlink(target, tmpName); err != nil {
			return err
		}
		if err := os.Rename(tmpName, path); err != nil {
			return err
		}
		return syncDir(dir)
	}
	genName, err := writeGen(certPEM, keyPEM)
	if err != nil {
		return err
	}
	prevGen := ""
	if target, err := os.Readlink(currentPath); err == nil {
		prevGen = filepath.Base(target)
	} else {
		// Migrate a legacy regular-file pair into a generation
		// first so canonical symlink installation never resolves
		// to a torn pair.
		if oldCert, cerr := readStateFileBounded(crt, 1<<20); cerr == nil {
			if oldKey, kerr := readStateFileBounded(key, 1<<20); kerr == nil {
				if oldGen, gerr := writeGen(oldCert, oldKey); gerr == nil {
					prevGen = oldGen
					if err := swapLink(currentPath, oldGen); err != nil {
						return err
					}
				}
			}
		}
		if prevGen == "" {
			if err := swapLink(currentPath, genName); err != nil {
				return err
			}
			prevGen = genName
		}
	}
	for _, link := range []struct{ path, target string }{
		{crt, "acme.current/cert.pem"},
		{key, "acme.current/key.pem"},
	} {
		if target, err := os.Readlink(link.path); err != nil ||
			target != link.target {
			if err := swapLink(link.path, link.target); err != nil {
				return err
			}
		}
	}
	if prevGen != genName {
		if err := swapLink(currentPath, genName); err != nil {
			return err
		}
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), "acme.gen-") &&
				e.Name() != genName && e.Name() != prevGen {
				_ = os.RemoveAll(filepath.Join(dir, e.Name()))
			}
		}
		_ = syncDir(dir)
	}
	return nil
}

func (a *Agent) setACMEError(err error) {
	a.mu.Lock()
	a.acmeStatus = "error:" + err.Error()
	a.mu.Unlock()
}

// ensureACMEAccountKey returns the persisted account key,
// generating AND durably storing a fresh one before any ACME
// registration when none exists (round 9). The old flow let the
// manager generate the key inside Issue and wrote it only after
// issuance succeeded: a crash/power cut after the CA registered
// the account (or a failed order) lost the key, so every retry
// registered a brand-new account until Let's Encrypt rate-
// limited the node. A store failure aborts issuance instead of
// registering an account whose key cannot survive a restart.
func ensureACMEAccountKey(accountPath string) ([]byte, error) {
	if info, err := os.Lstat(accountPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("ACME account key %s is a symlink; refusing to follow it", accountPath)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("ACME account key %s is not a regular file; refusing to read or replace it", accountPath)
		}
		raw, err := readStateFileBounded(accountPath, 64<<10)
		if err != nil {
			// Never generate a replacement over an existing
			// but unreadable/oversized key: that orphans the
			// registered ACME account.
			return nil, fmt.Errorf("read ACME account key: %w", err)
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			return raw, nil
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat ACME account key: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(
		&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(accountPath, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("persist ACME account key before registration: %w", err)
	}
	return pemBytes, nil
}

func (a *Agent) issueACMEReal(domain, email string) ([]byte, []byte, error) {
	accountPath := filepath.Join(a.cfg.DataDir, "acme-account.key")
	accountKey, err := ensureACMEAccountKey(accountPath)
	if err != nil {
		return nil, nil, err
	}
	mgr := acme.NewManager("", email, filepath.Join(a.cfg.DataDir, "acme"), accountKey)
	if a.proxyServer != nil {
		// HTTP-01 is answered from this node's own port 80.
		a.proxyServer.SetChallengeResponder(mgr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res, err := mgr.Issue(ctx, domain, "node-doh-dot")
	// The key was persisted before registration; keep the file
	// in sync if the manager surfaced a different one, on the
	// failure path too — a registered account must never be
	// orphaned by a failed order.
	if len(mgr.AccountKeyPEM) > 0 &&
		string(mgr.AccountKeyPEM) != string(accountKey) {
		if werr := writeFileAtomic(accountPath, mgr.AccountKeyPEM, 0o600); werr != nil {
			log.Printf("[Node] ACME account key could not be persisted: %v", werr)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	return res.CertPEM, res.KeyPEM, nil
}

// transportReportLocked snapshots the real listener state.
func (a *Agent) transportReportLocked() TransportReport {
	rep := TransportReport{Error: a.transportsErr, CertExpiry: a.certNotAfter, ACMEStatus: a.acmeStatus}
	if a.dnsServer != nil {
		rep.DoHRunning, rep.DoTRunning, rep.Available = a.dnsServer.TransportsState()
	}
	return rep
}

// recentQueriesLocked collects the last queries of this connection's
// tenants only (multi-panel isolation), newest last, capped at 50.
func (a *Agent) recentQueriesLocked(conn *panelConnection) []RecentQuery {
	var out []RecentQuery
	for _, key := range conn.tenantKeys {
		tenant, ok := a.tenants[key]
		if !ok || tenant.stats == nil {
			continue
		}
		for _, q := range tenant.stats.GetRecentLogs() {
			out = append(out, RecentQuery{
				TenantID:    tenant.originalID(),
				Timestamp:   q.Timestamp.Format(time.RFC3339),
				ClientIP:    q.ClientIP,
				AccountName: q.AccountName,
				Protocol:    q.Protocol,
				Domain:      q.Domain,
				Action:      q.Action,
				Rule:        q.RuleMatched,
				LatencyMs:   int64(q.LatencyMs),
				Cached:      q.Cached,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp < out[j].Timestamp })
	if len(out) > 50 {
		out = out[len(out)-50:]
	}
	return out
}
